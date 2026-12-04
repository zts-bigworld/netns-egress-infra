"""代理出口：每套工作区一个上游代理，这一套的联网流量在它自己的命名空间里被强制转给它。

设计见 docs/02-设计/11-代理出口设计.md。这里做四件事：
- set_egress / clear_egress：校验、写（或删）root 专用的配置文件和转发程序的单元，记下摘要。只能在停止或失败时做。
- ensure：start 和 setup 共用（lifecycle.ensure_network 末尾）。有代理就先装规则（必须成功：没有规则就没法保证断网，
  工作区不能在那之前起来），再尽力启动转发程序。转发程序起不来、上游代理挂了，都**不拦着工作区启动**：规则已经把联网堵死了，
  工作区只是上不了网，管理员照常进得去（进入方向不受出口规则影响）。没配代理什么都不做。
- test_egress：页面上的「立即测试」。给转发程序发 SIGUSR1 让它马上经上游测一次，等新结果出来再返回。
- 账号口令只经标准输入进来，只写进 /etc/workspace-mgr/egress/wsNN.conf（0600，root）。不进 state.json、日志、
  命令行参数、错误信息。
"""

import hashlib
import ipaddress
import json
import os
import re

from . import config, errors, inventory, render, resources
from .errors import CtlError, UsageError
from .runner import UnmanagedFile
from .state import derive, derive_for

STEP = "代理出口"
_BAD = "代理参数不合法"
_ALLOWED_STATES = ("stopped", "failed")
_KEYS = frozenset(("type", "host", "port", "user", "password"))
_HOST_RE = re.compile(
    r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z",
    re.ASCII,
)
_DIGITS_AND_DOTS = re.compile(r"[0-9.]+\Z", re.ASCII)
_LISTEN_WAIT_SECONDS = 15


def _fail():
    raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")


def _run(runner, argv, timeout=30, ok=(0,)):
    res = runner.run(argv, timeout=timeout)
    if res.returncode not in ok:
        _fail()
    return res


# ---------------------------------------------------------------- 校验

def _clean_secret(value):
    """账号或口令：1 到 255 字节，不含控制字符。"""
    if type(value) is not str or not value:
        raise UsageError(_BAD)
    if len(value.encode("utf-8")) > 255 or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise UsageError(_BAD)
    return value


def validate_host(host):
    """主机名，或公网 IPv4。私网、回环、链路本地、运营商级 NAT 的 IPv4 一律拒绝：
    主机防火墙对工作区本来就不放行这些地址，配了也连不上。IPv6 不支持。"""
    if type(host) is not str or not host:
        raise UsageError(_BAD)
    if _DIGITS_AND_DOTS.fullmatch(host):
        try:
            addr = ipaddress.IPv4Address(host)
        except ValueError:
            raise UsageError(_BAD)
        if not addr.is_global or addr.is_multicast:
            raise UsageError(_BAD)
        return host
    if not _HOST_RE.fullmatch(host) or host.lower() == "localhost" or host.lower().endswith(".localhost"):
        raise UsageError(_BAD)
    return host


def parse_spec(text):
    """标准输入里的一段 JSON → 校验过的 dict（type、host、port、user、password）。任何不对都是同一句固定的话。"""
    if not isinstance(text, str) or not text.strip():
        raise UsageError(_BAD)
    if len(text.encode("utf-8", "replace")) > config.EGRESS_MAX_REQUEST_BYTES:
        raise UsageError(_BAD)
    try:
        data = json.loads(text)
    except ValueError:
        raise UsageError(_BAD)
    if not isinstance(data, dict) or not set(data) <= _KEYS:
        raise UsageError(_BAD)
    kind = data.get("type")
    port = data.get("port")
    if kind not in config.EGRESS_TYPES or type(port) is not int or not (1 <= port <= 65535):
        raise UsageError(_BAD)
    host = validate_host(data.get("host"))
    user, password = data.get("user"), data.get("password")
    if user is None and password is None:
        pass
    else:
        user, password = _clean_secret(user), _clean_secret(password)
        if ":" in user:  # HTTP Basic 里账号不能有冒号
            raise UsageError(_BAD)
    return {"type": kind, "host": host, "port": port, "user": user, "password": password}


def conf_text(spec):
    lines = [config.MANAGED_MARKER, "type=%s" % spec["type"], "host=%s" % spec["host"], "port=%d" % spec["port"]]
    if spec["user"] is not None:
        lines += ["user=%s" % spec["user"], "password=%s" % spec["password"]]
    return "\n".join(lines) + "\n"


def summary(rec):
    """给接口和页面看的摘要：没有账号口令，只说有没有账号。"""
    kind = rec.get("egressType")
    if not kind:
        return {"configured": False, "type": None, "host": None, "port": None, "auth": False}
    return {"configured": True, "type": kind, "host": rec["egressHost"], "port": rec["egressPort"], "auth": bool(rec["egressAuth"])}


# ---------------------------------------------------------------- 文件

def _unit_path(info):
    return os.path.join(config.SYSTEMD_DIR, info["egressUnit"])


def _write_files(ctx, ws_id, rec, spec):
    info = derive_for(ctx, ws_id)
    try:
        ctx.files.ensure_dir(config.EGRESS_DIR, 0o700)
        ctx.files.write_managed(_unit_path(info), unit_text(ctx, ws_id, rec), 0o644)
        # 这一套以前创建的，net-up.sh 里还没有「配置了代理就先装规则」那几行：重新渲染一份。
        wanted = os.path.join(info["scriptDir"], "net-up.sh")
        for dest, text, mode in render.render_all(
            ctx.template_dir, ws_id, rec["port"], resources.cpus_of(rec), resources.memory_of(rec), user=rec["user"],
        ):
            if dest == wanted:
                ctx.files.write_managed(dest, text, mode)
        ctx.files.write_managed(info["egressConf"], conf_text(spec), 0o600)
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")


def _remove_files(ctx, info):
    try:
        ctx.files.remove_managed(info["egressConf"])
        ctx.files.remove_managed(info["egressRules"])
        ctx.files.remove_managed(_unit_path(info))
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")


# ---------------------------------------------------------------- 规则：断网保护

# 私网、回环、链路本地、运营商级 NAT：代理配的是主机名时，转发程序可以连「任何公网地址的代理端口」，这些除外
_NOT_PUBLIC = "10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16"
_CHANNELS_SLOT = "\t\t# @CHANNELS@"
_FORWARDER_SLOT = "\t\t# @FORWARDER@"
_MARK_SLOT = 'drop comment "%s"' % config.EGRESS_RULES_MARK


def channels(ctx, ws_id):
    """通讯区开通了 Orca 通道、文件通道时，它要直连的目标工作区「地址, 端口」（设计 25、26）。
    这些地址都在这台服务器里面（另一套的命名空间），不出服务器；出口规则对它们不重定向、放行，否则通道被转给代理就断了。
    隔离自检也用它（lifecycle._channel_allowed）。"""
    from . import filelink, orcalink
    out = set()
    for comm, target in orcalink.enabled_pairs(ctx):
        if comm["id"] == ws_id:
            out.add((derive(target["id"], target.get("user"))["nsIp"], target["port"]))
    for comm, target in filelink.enabled_pairs(ctx):
        if comm["id"] == ws_id:
            out.add((derive(target["id"], target.get("user"))["nsIp"], config.FILES_NS_PORT))
    return sorted(out)


def forwarder_rules(host, port):
    """转发程序（uid 64800）的新连接能去哪：
    代理配的是 IP——只能连这个 IP 的这个端口（TCP），连 DNS 都不行；
    代理配的是主机名——只能问 EGRESS_RESOLVERS 的 53（查代理的名字），和连公网地址的这个端口（解析出来的地址会变）。
    host 在 parse_spec / 记录里已经校验过（只有字母、数字、点、连字符），可以原样写进规则。"""
    if _DIGITS_AND_DOTS.fullmatch(host):
        return ["ip daddr %s tcp dport %d accept" % (host, port)]
    return [
        "ip daddr { %s } meta l4proto { tcp, udp } th dport 53 accept" % ", ".join(config.EGRESS_RESOLVERS),
        "ip daddr != { %s } tcp dport %d accept" % (_NOT_PUBLIC, port),
    ]


def rules_text(template, ws_id, host, port, chans):
    """模板 → 这一套的规则文件：填上转发程序能去哪、通讯区的通道，版本标记里带上编号和内容摘要。返回 (文本, 标记)。
    模板对不上（占位不在）就抛 CtlError：宁可装不上让工作区起不来，也不装一份不对的。"""
    if template.count(_CHANNELS_SLOT) != 1 or template.count(_FORWARDER_SLOT) != 1 or template.count(_MARK_SLOT) != 1:
        _fail()
    elements = ", ".join("%s . %d" % (ip, p) for ip, p in chans)
    text = template.replace(_CHANNELS_SLOT, "\t\telements = { %s }" % elements if chans else "")
    text = text.replace(_FORWARDER_SLOT, "\n".join("\t\t" + line for line in forwarder_rules(host, port)))
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
    mark = "%s %s %s" % (config.EGRESS_RULES_MARK, ws_id, digest)
    return text.replace(_MARK_SLOT, 'drop comment "%s"' % mark), mark


def _netns_path(info):
    return config.NETNS_DIR + "/" + info["netns"]


def _in_ns(info, *argv):
    return [config.BIN["ip"], "netns", "exec", info["netns"], config.BIN["nft"]] + list(argv)


def _expected(ctx, ws_id, rec):
    try:
        template = render._load(ctx.template_dir, config.EGRESS_NFT)
    except OSError:
        _fail()
    return rules_text(template, ws_id, rec["egressHost"], rec["egressPort"], channels(ctx, ws_id))


def _write(ctx, path, text, mode):
    """内容变了才写。返回写没写。"""
    if ctx.files.read_text(path) == text:
        return False
    try:
        if os.path.dirname(path) == config.EGRESS_DIR:
            ctx.files.ensure_dir(config.EGRESS_DIR, 0o700)
        ctx.files.write_managed(path, text, mode)
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        _fail()
    return True


def unit_text(ctx, ws_id, rec):
    """转发程序的单元。末尾带上转发程序本身的摘要：升级换了转发程序，单元跟着变，fw-compat 就会把正在跑的重启一次，
    换上新的（不然要等这一套下次停止再启动）。"""
    template = render._load(ctx.template_dir, "wsNN-egress.service")
    text = render.render_text(template, ws_id, rec["port"], resources.cpus_of(rec), resources.memory_of(rec), user=rec["user"])
    program = ctx.files.read_text(config.EGRESS_BIN)
    if program:
        text += "# workspace-egress %s\n" % hashlib.sha256(program.encode("utf-8")).hexdigest()[:12]
    return text


def refresh_files(ctx, ws_id, rec):
    """这一套的规则文件和转发程序的单元按现在的配置、模板重写（内容变了才写）。返回单元有没有变（变了要 daemon-reload）。"""
    info = derive_for(ctx, ws_id)
    text, _mark = _expected(ctx, ws_id, rec)
    _write(ctx, info["egressRules"], text, 0o600)
    return _write(ctx, _unit_path(info), unit_text(ctx, ws_id, rec), 0o644)


def install_rules(ctx, ws_id, rec):
    """装上这一套的出口规则（断网保护）。必须成功，否则抛 CtlError。整张表原子替换。"""
    info = derive_for(ctx, ws_id)
    if refresh_files(ctx, ws_id, rec):
        _run(ctx.runner, [config.BIN["systemctl"], "daemon-reload"], timeout=60)
    _run(ctx.runner, _in_ns(info, "-f", info["egressRules"]), timeout=30)


def _loaded_mark(ctx, info, mark):
    res = ctx.runner.run(_in_ns(info, "list", "table", "inet", config.EGRESS_TABLE), timeout=15)
    return res.returncode == 0 and ('comment "%s"' % mark) in (res.stdout or "")


def guard_state(ctx, rec, info):
    """断网保护在不在：命名空间里装着的，就是按现在的配置生成的那一份。命名空间不在（还没起过网络）返回 None。"""
    if not rec.get("egressType"):
        return None
    if not ctx.files.exists(_netns_path(info)):
        return None
    try:
        _text, mark = _expected(ctx, info["id"], rec)
    except CtlError:
        return False
    return _loaded_mark(ctx, info, mark)


def reassert(ctx):
    """fw-compat（每 30 秒）调：配了代理、命名空间在的套，装着的规则不是按现在的配置生成的那一份（被删了、是旧版、
    换了代理、通讯区开关了通道），就重新装。转发程序的单元也换成现在的模板；单元变了（升级换了模板或转发程序），
    正在跑的转发程序重启一次（try-restart，没在跑的不动），断一两秒，换上新的。尽力而为，一套失败不影响别的。返回补装了几套。"""
    fixed = 0
    changed_units = []
    for ws_id, rec in sorted(ctx.store.records().items()):
        if rec["state"] == "destroyed" or not rec.get("egressType"):
            continue
        try:
            info = derive_for(ctx, ws_id)
            if refresh_files(ctx, ws_id, rec):
                changed_units.append(info["egressUnit"])
            if not ctx.files.exists(_netns_path(info)):
                continue
            _text, mark = _expected(ctx, ws_id, rec)
            if not _loaded_mark(ctx, info, mark):
                _run(ctx.runner, _in_ns(info, "-f", info["egressRules"]), timeout=30)
                fixed += 1
        except (CtlError, OSError):
            continue
    if changed_units:
        if ctx.runner.run([config.BIN["systemctl"], "daemon-reload"], timeout=60).returncode == 0:
            for unit in changed_units:
                ctx.runner.run([config.BIN["systemctl"], "try-restart", unit], timeout=60)
    return fixed


# ---------------------------------------------------------------- 命令

def _guard(ctx, ws_id):
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if rec["state"] not in _ALLOWED_STATES:
        raise CtlError(errors.PRECONDITION, "状态", "运行中要先停止，再改代理出口")
    return rec


def set_egress(cmd, ctx):
    ws_id = cmd.ws_id
    rec = _guard(ctx, ws_id)
    spec = parse_spec(ctx.read_request(config.EGRESS_MAX_REQUEST_BYTES))
    info = derive_for(ctx, ws_id)
    had_conf = ctx.files.is_regular_file(info["egressConf"])
    with ctx.store.id_lock(ws_id):
        _write_files(ctx, ws_id, rec, spec)
        try:
            _run(ctx.runner, [config.BIN["systemctl"], "daemon-reload"], timeout=60)
            ctx.store.set_egress(ws_id, spec["type"], spec["host"], spec["port"], spec["user"] is not None)
        except CtlError:
            if not had_conf:
                try:
                    ctx.files.remove_managed(info["egressConf"])
                except (OSError, UnmanagedFile):
                    pass
            raise
        # 命名空间已经在（停止的套也在）：马上装上规则，不等下次启动——停着的时候命名空间里也可能有进程（文件通道）。
        # 装不上就报错，但配置留着：启动时、fw-compat 每 30 秒都会再装，装不上工作区起不来，不会在没有规则时联网
        rec = ctx.store.get(ws_id)
        refresh_files(ctx, ws_id, rec)  # 开机时 net-up.sh、转发程序起来前都要用这份规则文件
        if ctx.files.exists(_netns_path(info)):
            install_rules(ctx, ws_id, rec)
    return {"id": ws_id, "egress": summary(ctx.store.get(ws_id))}


def clear_egress(cmd, ctx):
    ws_id = cmd.ws_id
    _guard(ctx, ws_id)
    info = derive_for(ctx, ws_id)
    with ctx.store.id_lock(ws_id):
        _stop_and_clean(ctx, info)
        ctx.store.set_egress(ws_id)
    return {"id": ws_id, "egress": summary(ctx.store.get(ws_id))}


def _stop_and_clean(ctx, info):
    """停转发程序、删命名空间里的规则、删配置和单元。每一步都容忍「本来就没有」。"""
    systemctl = config.BIN["systemctl"]
    _run(ctx.runner, [systemctl, "stop", info["egressUnit"]], timeout=60, ok=(0, 5))
    if ctx.files.is_regular_file(_unit_path(info)):
        _run(ctx.runner, [systemctl, "disable", info["egressUnit"]], timeout=30, ok=(0, 1, 5))
    # 命名空间在停止之后还在，规则也在：改成不走代理时必须把它删掉，不然这一套会被一条没有转发程序的规则断网。
    # 命名空间或表不存在时 nft 返回 1，都算通过。
    _run(ctx.runner, [config.BIN["ip"], "netns", "exec", info["netns"], config.BIN["nft"], "delete", "table", "inet", "wsegress"],
         timeout=30, ok=(0, 1))
    _run(ctx.runner, _in_ns(info, "delete", "table", "inet", config.EGRESS_LEGACY_TABLE), timeout=30, ok=(0, 1))
    _remove_files(ctx, info)
    _run(ctx.runner, [systemctl, "daemon-reload"], timeout=60)


# ---------------------------------------------------------------- start / setup 共用

def _listening(ctx, info):
    res = ctx.runner.run([config.BIN["ip"], "netns", "exec", info["netns"], config.BIN["ss"], "-Hltn"], timeout=15)
    if res.returncode != 0:
        return False
    return any(
        addr == "127.0.0.1" and port == config.EGRESS_TCP_PORT
        for addr, port, _line in inventory.parse_listeners(res.stdout)
    )


def ensure(ctx, ws_id):
    """这一套配了代理：先装规则（必须成功），再尽力启动转发程序。没配就什么都不做。返回 True 表示转发程序没起来（降级）。

    顺序是先规则、后转发程序：转发程序没起来的时候，规则已经把直连堵死了（连接被拒绝），不会有直连的空窗。
    规则装不上就失败：那样就没法保证这一套是断网的，工作区不能起来。转发程序起不来则不然：工作区照常启动，只是没有网络，
    管理员能进去排查或改配置；systemd 会不断重启转发程序（Restart=always），上游一恢复就自动通了。
    """
    rec = ctx.store.get(ws_id) or {}
    if not rec.get("egressType"):
        return False
    info = derive_for(ctx, ws_id)
    install_rules(ctx, ws_id, rec)
    try:
        if not ctx.files.is_regular_file(info["egressConf"]) or not ctx.files.is_regular_file(_unit_path(info)):
            _fail()
        _run(ctx.runner, [config.BIN["systemctl"], "start", info["egressUnit"]], timeout=60)
        deadline = ctx.monotonic() + _LISTEN_WAIT_SECONDS
        while not _listening(ctx, info):
            if ctx.monotonic() >= deadline:
                _fail()
            ctx.sleep(1)
        # 开机时也要先于工作区起来（单元里 Before= 了工作区的几个单元）
        _run(ctx.runner, [config.BIN["systemctl"], "enable", info["egressUnit"]], timeout=30)
    except CtlError:
        return True
    return False


def stop_forwarder(ctx, ws_id):
    """stop 用：停转发程序（规则留着，命名空间还在，没有空窗）。没配代理的套什么都不做。"""
    rec = ctx.store.get(ws_id) or {}
    if not rec.get("egressType"):
        return
    _run(ctx.runner, [config.BIN["systemctl"], "stop", derive(ws_id)["egressUnit"]], timeout=60, ok=(0, 5))


# 转发程序用 sd_notify 的 STATUS= 告诉 systemd 的那一行。固定形状；不符合就当没有（不信任它的内容）。
_NUM = r"\d{1,12}"
_STATUS_RE = re.compile(
    r"egress ok=([01]) ms=(\d{1,7}) at=(%s) n=(\d{1,9}) fails=(\d{1,6}) kind=(connect|handshake|auth|refused|dns|timeout|-) "
    r"h=((?:\d{1,7}|x)(?:,(?:\d{1,7}|x)){0,9}|-)" % _NUM,
    re.ASCII,
)


def parse_health(text):
    """StatusText → {ok, ms, at, n, fails, kind, history}。形状不对返回 None。ms=0 表示没有（还没测通过）。"""
    match = _STATUS_RE.fullmatch(text or "")
    if not match:
        return None
    ok, ms, at, n, fails, kind, history = match.groups()
    return {
        "ok": ok == "1",
        "ms": int(ms) or None,
        "at": int(at),
        "n": int(n),
        "fails": int(fails),
        "kind": None if kind == "-" else kind,
        "history": [] if history == "-" else [None if item == "x" else int(item) for item in history.split(",")],
    }


def _show(ctx, unit):
    res = ctx.runner.run([
        config.BIN["systemctl"], "show", unit, "-p", "ActiveState", "-p", "SubState", "-p", "StatusText", "-p", "NRestarts",
        "--no-pager",
    ], timeout=15)
    out = {}
    if res.returncode == 0:
        for line in res.stdout.splitlines():
            key, sep, value = line.partition("=")
            if sep:
                out[key.strip()] = value.strip()
    return out


def status(ctx, rec, info):
    """status 用：摘要、转发程序的现场、上游代理的健康（延迟）。账号口令不在里面。"""
    out = summary(rec)
    if not out["configured"]:
        out.update({"unit": None, "ok": False, "health": None, "guard": None, "restarts": None})
        return out
    shown = _show(ctx, info["egressUnit"])
    active = shown.get("ActiveState") == "active" and shown.get("SubState") == "running"
    out["unit"] = {"active": shown.get("ActiveState") or "unknown", "sub": shown.get("SubState") or "unknown"}
    out["ok"] = bool(active and _listening(ctx, info))
    out["health"] = parse_health(shown.get("StatusText")) if active else None
    # 转发程序自己重启过几次（崩了、看门狗、内存超限；这一套启动时清零）。每次重启，这一套正在用的连接都会断一下：
    # 网速时断时续时，看它就知道是不是隔离区这边的原因
    restarts = shown.get("NRestarts", "")
    out["restarts"] = int(restarts) if restarts.isdigit() and len(restarts) <= 9 else None
    # 断网保护（规则）在不在：True 在、False 不在（fw-compat 半分钟内补上）、None 还没有命名空间
    out["guard"] = guard_state(ctx, rec, info)
    return out


_TEST_WAIT_SECONDS = 25  # 一次探测最坏要走完两种 DNS 走法的超时


def test_egress(cmd, ctx):
    """立即测一次这一套的上游代理：让转发程序马上经上游做一次真实的 DNS 往返，等新结果出来再返回延迟。

    不要求工作区在运行，但转发程序要在跑。没在跑就如实说，不当成错误。"""
    ws_id = cmd.ws_id
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if not rec.get("egressType"):
        raise CtlError(errors.PRECONDITION, STEP, "这一套没有配置代理出口")
    info = derive_for(ctx, ws_id)
    shown = _show(ctx, info["egressUnit"])
    if not (shown.get("ActiveState") == "active" and shown.get("SubState") == "running"):
        return {"id": ws_id, "forwarder": False, "health": None, "timedOut": False}
    before = parse_health(shown.get("StatusText"))
    seen = before["n"] if before else -1
    _run(ctx.runner, [config.BIN["systemctl"], "kill", "--kill-who=main", "--signal=SIGUSR1", info["egressUnit"]], timeout=15)
    deadline = ctx.monotonic() + _TEST_WAIT_SECONDS
    latest = before
    while True:
        latest = parse_health(_show(ctx, info["egressUnit"]).get("StatusText")) or latest
        if latest and latest["n"] > seen:
            return {"id": ws_id, "forwarder": True, "health": latest, "timedOut": False}
        if ctx.monotonic() >= deadline:
            return {"id": ws_id, "forwarder": True, "health": latest, "timedOut": True}
        ctx.sleep(1)
