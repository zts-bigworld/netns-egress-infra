"""本地算力站（设计 29）在主机上的一头：每套一个专用账号 wsNNc、配对文件、档位设置、断开、状态。

- 专用账号 wsNNc：没有密码、不能 sudo，登录 shell 是 /bin/sh（sshd 经它运行强制命令），但它的钥匙带 restrict 和
  command="compute-gate"，主机 sshd 的 Match User ws*c 又会强制 compute-gate，所以它只能跑网关。
- authorized_keys 放在 /etc/workspace-compute/keys/<账号>，root 的，账号自己改不了。里面有两种钥匙：
  一次性配对钥匙（带 expiry-time，只能跑 compute-gate --pair）和配对成功后登记的长期钥匙（只能跑 compute-gate）。
- 档位：/var/lib/workspace-compute/<套>/policy.json = {"server": 服务器上限, "set": 这一套的设置}，网关读它；
  这个文件 root 写、账号只读。读不到就是一档都不允许。
- 上次在线：/var/lib/workspace-compute/<套>/seen.json = {"lastOnline", "lastXfer"}，root 写（fw-compat 每 30 秒问一次在线的网关，
  见 record_seen）。网关写不了这里，电脑不在线时网关也不在，所以由 root 记。
- 私钥只出现在 pair-file 命令的输出里（面板经 SSH 取走，写进客户安装包），不进命令行参数、日志、状态文件。
  生成它用的临时文件在 /run/workspace-ctl，用完即删。所有失败只用固定文字，不转发外部命令的输出。
- 配对登记：网关以 wsNNc 运行，写不了 root 的钥匙文件（故意的）。它把电脑交上来的长期公钥写成
  /run/workspace-compute/<套>/pair-request.json，path 单元 workspace-compute-register@<套>.path 看到就以 root 运行
  register-key（不在 sudoers 里），这里把请求当不可信输入核对后登记，结果写回 pair-result.json 交给网关。
"""

import datetime
import json
import os
import re

from . import computeproto, config, errors, features, residue, role
from .errors import CtlError, UsageError
from .files import parse_key
from .provision import _ensure_no_sudo, _passwd
from .runner import UnmanagedFile
from .state import derive_for

STEP = "本地算力站"
_FAIL = "这一步失败"
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?$", re.ASCII)
_ID_RE = re.compile(r"^[0-9a-f]{16}$", re.ASCII)
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$", re.ASCII)
PAIR_HOST_KEY = "/etc/ssh/ssh_host_ed25519_key.pub"
STATION_KEY_KIND = "ssh-ed25519"  # 算力站生成的长期钥匙只收这一种


def _fail(message=_FAIL):
    raise CtlError(errors.STEP_FAILED, STEP, message)


def _pre(message):
    raise CtlError(errors.PRECONDITION, STEP, message)


def account(ws_id):
    return ws_id + "c"


def paths(ws_id):
    d = "%s/%s" % (config.COMPUTE_STATE_DIR, ws_id)
    return {"dir": d, "policy": d + "/policy.json", "pair": d + "/pair.json", "seen": d + "/seen.json",
            "keys": "%s/%s" % (config.COMPUTE_KEYS_DIR, account(ws_id)),
            "run": "%s/%s" % (config.COMPUTE_RUN_DIR, ws_id),
            "sock": "%s/%s/gate.sock" % (config.COMPUTE_RUN_DIR, ws_id),
            "request": "%s/%s/pair-request.json" % (config.COMPUTE_RUN_DIR, ws_id),
            "result": "%s/%s/pair-result.json" % (config.COMPUTE_RUN_DIR, ws_id)}


def register_unit(ws_id):
    return config.COMPUTE_REGISTER_UNIT % ws_id


# ---------------------------------------------------------------- 检查和请求

def _record(ctx, ws_id):
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if role.is_comm(rec):
        _pre("通讯区没有本地算力站")
    if rec["state"] in ("destroying", "destroyed"):
        _pre("这一套已经拆除或正在拆除")
    return rec


def _server_features(ctx):
    return features.read_compute(ctx.files)


def _need_enabled(ctx):
    feats = _server_features(ctx)
    if not feats["enabled"]:
        _pre(features.describe_compute(feats))
    return feats


def _json_request(ctx):
    text = ctx.read_request(config.COMPUTE_MAX_REQUEST_BYTES)
    if text is None or not str(text).strip():
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        raise UsageError("请求不合法")
    if not isinstance(data, dict):
        raise UsageError("请求不合法")
    return data


def _int(value, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise UsageError("请求不合法")
    return value


def parse_pair_request(data):
    extra = set(data) - {"days", "host", "port"}
    if extra:
        raise UsageError("请求不合法")
    days = _int(data.get("days", config.COMPUTE_PAIR_DEFAULT_DAYS), *config.COMPUTE_PAIR_DAYS)
    host = data.get("host")
    if not isinstance(host, str) or not _HOST_RE.match(host):
        raise UsageError("请求不合法")
    port = _int(data.get("port", 22), 1, 65535)
    return days, host, port


def parse_set_request(data):
    if set(data) != {"tiers"} or not isinstance(data["tiers"], list):
        raise UsageError("请求不合法")
    tiers = data["tiers"]
    if any(not isinstance(t, str) for t in tiers) or len(set(tiers)) != len(tiers) or any(t not in features.COMPUTE_TIERS for t in tiers):
        raise UsageError("请求不合法")
    return [t for t in features.COMPUTE_TIERS if t in tiers]


# ---------------------------------------------------------------- 策略文件

def read_policy(ctx, ws_id):
    text = ctx.files.read_text(paths(ws_id)["policy"])
    try:
        data = json.loads(text) if text else {}
    except ValueError:
        data = {}
    out = {"server": [], "set": []}
    for k in out:
        v = data.get(k) if isinstance(data, dict) else None
        if isinstance(v, list):
            out[k] = [t for t in features.COMPUTE_TIERS if t in v]
    return out


def _write_policy(ctx, ws_id, set_tiers, server_tiers):
    p = paths(ws_id)
    try:
        ctx.files.ensure_dir(p["dir"], 0o755)
        ctx.files.write_plain(p["policy"], json.dumps({"server": server_tiers, "set": set_tiers}) + "\n", 0o644)
    except OSError:
        _fail()


def refresh_server_limits(ctx):
    """服务器上限变了（重装改了 COMPUTE=）：把每一套已有的策略文件里的 server 换成现在的，设置超过的部分一并降下来。
    网关 5 秒内就会通知在线的算力站。返回改了几套。"""
    server = _server_features(ctx)
    tiers = server["tiers"] if server["enabled"] else []
    changed = 0
    for ws_id in sorted(ctx.store.records()):
        if ctx.files.read_text(paths(ws_id)["policy"]) is None:
            continue
        cur = read_policy(ctx, ws_id)
        new_set = [t for t in cur["set"] if t in tiers]
        if cur["server"] != tiers or cur["set"] != new_set:
            _write_policy(ctx, ws_id, new_set, tiers)
            changed += 1
    return changed


# 装算力站之前建的套，单元文件是旧模板：没有 /run/compute 的绑定，也挡不住 /etc/workspace-compute、/var/lib/workspace-compute
# （第 1 阶段交接第八节第 6 条）。桌面、文件通道的单元每次启动按模板重写，智能体的单元用之前重写；只有主单元和装环境的单元
# 没人重写，这里补上。只在服务器带算力站时做（没带的服务器没有这些文件，不动它的单元）。
_REFRESH_STATES = ("running", "stopped", "failed")


def refresh_units(ctx):
    """服务器带算力站时，没拆除的套的 wsNN.service、wsNN-setup.service 按现在的模板重写（磁盘上有、内容不一样才写），
    改了就 daemon-reload。不重启：运行中的套下次重启才生效。正在操作的套（拿不到编号锁）这次跳过，半分钟后再来。
    返回改了几个文件。"""
    from . import render, resources
    if not _server_features(ctx)["enabled"]:
        return 0
    changed = 0
    for ws_id in sorted(ctx.store.records()):
        try:
            with ctx.store.id_lock(ws_id):
                rec = ctx.store.get(ws_id)
                if rec is None or rec["state"] not in _REFRESH_STATES:
                    continue
                info = derive_for(ctx, ws_id)
                wanted = (os.path.join(config.SYSTEMD_DIR, info["units"][1]), os.path.join(config.SYSTEMD_DIR, info["setupUnit"]))
                for dest, text, mode in render.render_all(ctx.template_dir, ws_id, rec["port"], resources.cpus_of(rec),
                                                          resources.memory_of(rec), user=rec["user"]):
                    if dest not in wanted:
                        continue
                    current = ctx.files.read_text(dest)
                    if current is not None and current != text:
                        ctx.files.write_managed(dest, text, mode)
                        changed += 1
        except (CtlError, UnmanagedFile, OSError):
            continue
    if changed:
        ctx.runner.run([config.BIN["systemctl"], "daemon-reload"], timeout=60)
    return changed


# ---------------------------------------------------------------- 专用账号

def _ensure_account(ctx, ws_id):
    user = account(ws_id)
    home = paths(ws_id)["dir"]
    owner = _passwd(ctx.runner, derive_for(ctx, ws_id)["user"])
    if owner is None:
        _fail()
    try:
        ctx.files.ensure_dir(config.COMPUTE_STATE_DIR, 0o755)
        ctx.files.ensure_dir(home, 0o755)
        ctx.files.ensure_dir(config.COMPUTE_KEYS_DIR.rsplit("/", 1)[0], 0o755)
        ctx.files.ensure_dir(config.COMPUTE_KEYS_DIR, 0o755)
    except OSError:
        _fail()
    existing = _passwd(ctx.runner, user)
    if existing is None:
        # 家目录是 root 的状态目录（不建新的）：账号只读，改不了策略。属于这一套的组，网关才能把套接字交给这一套的组
        ctx.runner.run([config.BIN["useradd"], "--system", "--user-group", "--no-create-home", "--home-dir", home,
                        "--shell", config.COMPUTE_SHELL, "--groups", owner[0], user], timeout=30)
        existing = _passwd(ctx.runner, user)  # useradd 的退出码不可信，以 getent 为准
    if existing is None or existing[5] != home or existing[6] != config.COMPUTE_SHELL:
        _fail()
    if not existing[2].isdigit() or int(existing[2]) == 0 or existing[2] == owner[2]:
        _fail()
    if ctx.runner.run([config.BIN["passwd"], "-l", user], timeout=15).returncode != 0:
        _fail()
    _ensure_no_sudo(ctx, user)
    return int(existing[2])


def _tmpfiles_path(ws_id):
    return "/etc/tmpfiles.d/workspace-compute-%s.conf" % ws_id


def _ensure_runtime_dir(ctx, ws_id, uid_user):
    """网关的套接字目录 /run/workspace-compute/wsNN：属主 wsNNc、组是这一套的组、0750。
    网关（wsNNc）能在里面建套接字；工作区（那一套的组）只能进去连它，不能建也不能删任何东西（组没有写权限，
    隔离区里它还是只读绑定的）。/run 重启就空，所以另写一条 tmpfiles 配置让系统启动时重建。"""
    d = paths(ws_id)["run"]
    group = derive_for(ctx, ws_id)["user"]
    try:
        ctx.files.ensure_dir(config.COMPUTE_RUN_DIR, 0o755)
        ctx.files.ensure_dir(d, 0o750)
    except OSError:
        _fail()
    if ctx.runner.run([config.BIN["chown"], "%s:%s" % (account(ws_id), group), d], timeout=15).returncode != 0:
        _fail()
    text = "%s\nd %s 0750 %s %s -\n" % (config.MANAGED_MARKER, d, account(ws_id), group)
    try:
        ctx.files.write_managed(_tmpfiles_path(ws_id), text, 0o644)
    except (OSError, UnmanagedFile):
        _fail()


# ---------------------------------------------------------------- authorized_keys

def _read_keys(ctx, ws_id):
    """[(原文行, 是不是一次性的)]。"""
    text = ctx.files.read_text(paths(ws_id)["keys"]) or ""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append((line, (" " + config.COMPUTE_PAIR_COMMENT) in line))
    return out


def _write_keys(ctx, ws_id, lines):
    p = paths(ws_id)
    try:
        if lines:
            ctx.files.write_plain(p["keys"], "\n".join(lines) + "\n", 0o644)
        else:
            ctx.files.remove_plain(p["keys"])
    except OSError:
        _fail()


def _expiry(moment):
    """authorized_keys 的 expiry-time：按服务器的本地时区写，不带后缀。OpenSSH 8.9（Ubuntu 22.04）不认 Z 结尾的 UTC 写法：
    整行被当成「bad key options: invalid expires time」跳过，一次性钥匙就登录不进来（2026-11-24 测试机实测，见 test_real_sshd）。"""
    return moment.astimezone().strftime("%Y%m%d%H%M%S")


def pair_line(pair_id, pub_kind, pub_b64, expires):
    """一次性配对钥匙这一行：restrict（不要终端、转发、代理、用户 rc），只能跑 compute-gate --pair，到期自动失效。"""
    return 'restrict,command="%s --pair %s",expiry-time="%s" %s %s %s%s' % (
        config.COMPUTE_GATE_BIN, pair_id, _expiry(expires), pub_kind, pub_b64, config.COMPUTE_PAIR_COMMENT, pair_id)


def station_line(pub_kind, pub_b64):
    return 'restrict,command="%s" %s %s %s' % (config.COMPUTE_GATE_BIN, pub_kind, pub_b64, config.COMPUTE_STATION_COMMENT)


def register_station_key(ctx, ws_id, pub_text):
    """配对成功时登记电脑的长期钥匙：一套一台电脑，换电脑时旧的作废；同时撤掉一次性钥匙。返回指纹。"""
    _record(ctx, ws_id)
    kind, b64, _c, fp = parse_key(pub_text)
    _write_keys(ctx, ws_id, [station_line(kind, b64)])
    for f in (paths(ws_id)["pair"], paths(ws_id)["seen"]):  # 可能换了一台电脑：上一台的上次在线、传输记录不算
        try:
            ctx.files.remove_plain(f)
        except OSError:
            pass
    return fp


# ---------------------------------------------------------------- 配对登记（网关 → path 单元 → 这里）

def _enable_register(ctx, ws_id):
    """开着这一套的配对登记：网关写下请求，root 马上处理。单元模板由 setup.sh --compute 装。"""
    res = ctx.runner.run([config.BIN["systemctl"], "enable", "--now", register_unit(ws_id)], timeout=60)
    if res.returncode != 0:
        _fail("没能开启配对登记（workspace-compute-register 单元），请重新安装并勾选本地算力站")


def _disable_register(ctx, ws_id):
    ctx.runner.run([config.BIN["systemctl"], "disable", "--now", register_unit(ws_id)], timeout=60)


def parse_register_request(raw):
    """网关写的配对请求 → {"pairId", "nonce", "pub"}。网关是没有特权的账号，它写的东西当不可信输入：
    只认这四个字段、版本 1、编号和随机数的格式；公钥在后面登记时再按 parse_key 严格检查。不对返回 None。"""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, AttributeError):
        return None
    if not isinstance(data, dict) or set(data) != {"v", "pairId", "nonce", "pub"} or data["v"] != 1:
        return None
    if not all(isinstance(data[k], str) for k in ("pairId", "nonce", "pub")):
        return None
    if not _ID_RE.match(data["pairId"]) or not _NONCE_RE.match(data["nonce"]):
        return None
    return {"pairId": data["pairId"], "nonce": data["nonce"], "pub": data["pub"]}


def _pending_pair(ctx, ws_id):
    """现在等着配对的那一次：(配对编号, 一次性公钥的 base64, 过期了没有)。没有返回 None。"""
    raw = ctx.files.read_text(paths(ws_id)["pair"])
    try:
        info = json.loads(raw) if raw else None
        pair_id = info["pairId"]
        exp = datetime.datetime.strptime(info["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except (ValueError, KeyError, TypeError):
        return None
    if not isinstance(pair_id, str) or not _ID_RE.match(pair_id):
        return None
    for line, one_time in _read_keys(ctx, ws_id):
        fields = line.split()
        if one_time and len(fields) >= 3 and fields[-1] == config.COMPUTE_PAIR_COMMENT + pair_id:
            return pair_id, fields[-2], exp <= _now(ctx)
    return None


def _try_register(ctx, ws_id, req):
    """核对并登记。返回 (None, 指纹) 或 (失败代码, None)。代码给网关转告电脑，电脑上的设置页面按它说原因。"""
    rec = ctx.store.get(ws_id)
    if rec is None or role.is_comm(rec) or rec["state"] in ("destroying", "destroyed") or not _server_features(ctx)["enabled"]:
        return "unavailable", None
    pending = _pending_pair(ctx, ws_id)
    if pending is None or pending[0] != req["pairId"]:
        return "used", None  # 已经用过、已作废，或者又生成了新的配对文件
    if pending[2]:
        return "expired", None
    try:
        kind, b64, _c, _fp = parse_key(req["pub"])
    except UsageError:
        return "invalid", None
    if kind != STATION_KEY_KIND or b64 == pending[1]:
        return "invalid", None  # 长期钥匙必须是电脑新生成的，不能拿配对文件里的一次性钥匙充数
    return None, register_station_key(ctx, ws_id, req["pub"])


def register_key(cmd, ctx):
    """workspace-ctl compute register-key wsNN：只由 workspace-compute-register@wsNN.service（root）调用。

    请求文件必须是 wsNNc 自己的普通文件（不跟随链接、限大小），读完先删（path 单元看的是它在不在，删了才不会反复触发）。
    读不懂就不回（网关等不到结果会告诉电脑超时）；读得懂就把结果写回 pair-result.json，属主 wsNNc、0600。"""
    ws_id = cmd.ws_id
    p = paths(ws_id)
    entry = _passwd(ctx.runner, account(ws_id))
    if entry is None or not entry[2].isdigit() or not entry[3].isdigit() or int(entry[2]) == 0:
        # 没有这个账号就不可能有它写的请求；有文件也照样删掉（path 单元按文件在不在触发，留着会反复触发）
        try:
            ctx.files.remove_plain(p["request"])
        except OSError:
            pass
        return {"id": ws_id, "handled": False}
    uid, gid = int(entry[2]), int(entry[3])
    try:
        raw = ctx.files.read_owned(p["request"], uid, config.COMPUTE_MAX_REQUEST_BYTES)
    except OSError:
        raw = b""  # 链接、目录、不是这个账号的、太大：当作坏请求，照样删掉
    if raw is None:
        return {"id": ws_id, "handled": False}
    try:
        ctx.files.remove_plain(p["request"])
    except OSError:
        pass
    req = parse_register_request(raw)
    if req is None:
        return {"id": ws_id, "handled": True, "paired": False, "code": "invalid"}
    code, fp = _try_register(ctx, ws_id, req)
    result = {"v": 1, "nonce": req["nonce"], "ok": code is None}
    if code is None:
        result["fingerprint"] = fp
    else:
        result["code"] = code
    try:
        ctx.files.write_owned(p["result"], json.dumps(result) + "\n", 0o600, uid, gid)
    except OSError:
        pass  # 写不回去：配对已经登记了的话，电脑下次用长期钥匙就能连上
    out = {"id": ws_id, "handled": True, "paired": code is None}
    if code is None:
        out["fingerprint"] = fp
    else:
        out["code"] = code
    return out


# ---------------------------------------------------------------- 命令

def _now(ctx):
    return datetime.datetime.fromtimestamp(ctx.clock(), datetime.timezone.utc).replace(microsecond=0)


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _tmp_files(ws_id):
    base = config.RUN_DIR + "/computepair-" + ws_id
    return base, base + ".pub"


def _host_key(ctx):
    text = ctx.files.read_text(PAIR_HOST_KEY)
    if not text:
        _fail("读不到这台服务器的 SSH 主机公钥")
    kind, b64, _c, fp = parse_key(text)
    return kind + " " + b64, fp


def pair_file(cmd, ctx):
    ws_id = cmd.ws_id
    _record(ctx, ws_id)
    feats = _need_enabled(ctx)
    days, host, port = parse_pair_request(_json_request(ctx))
    host_key, host_fp = _host_key(ctx)
    uid = _ensure_account(ctx, ws_id)
    _ensure_runtime_dir(ctx, ws_id, uid)
    _enable_register(ctx, ws_id)
    current = read_policy(ctx, ws_id)
    if current["server"] != feats["tiers"]:
        _write_policy(ctx, ws_id, [t for t in current["set"] if t in feats["tiers"]], feats["tiers"])

    priv, pub = _tmp_files(ws_id)
    now = _now(ctx)
    expires = now + datetime.timedelta(days=days)
    pair_id = os.urandom(8).hex() if not hasattr(ctx, "random_id") else ctx.random_id()
    try:
        ctx.files.ensure_dir(config.RUN_DIR, 0o700)
        for f in (priv, pub):
            ctx.files.remove_plain(f)  # ssh-keygen 不覆盖已有的文件
        gen = ctx.runner.run([config.BIN["ssh-keygen"], "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", priv], timeout=30)
        priv_text, pub_text = ctx.files.read_text(priv), ctx.files.read_text(pub)
        if gen.returncode != 0 or not priv_text or not pub_text:
            _fail("没能生成钥匙")
        kind, b64, _c, fp = parse_key(pub_text)
    finally:
        for f in (priv, pub):
            try:
                ctx.files.remove_plain(f)
            except OSError:
                pass
    # 新的一次性钥匙换掉旧的；已经配对的长期钥匙留着，直到新的电脑配对成功才换（换电脑时旧电脑到那时才作废）
    keep = [line for line, one_time in _read_keys(ctx, ws_id) if not one_time]
    _write_keys(ctx, ws_id, keep + [pair_line(pair_id, kind, b64, expires)])
    p = paths(ws_id)
    try:
        ctx.files.write_plain(p["pair"], json.dumps({"pairId": pair_id, "fingerprint": fp, "expires": _iso(expires),
                                                     "created": _iso(now)}) + "\n", 0o644)
    except OSError:
        _fail()
    return {"id": ws_id, "user": account(ws_id), "expires": _iso(expires), "pairId": pair_id,
            "pairFile": {"v": 1, "user": account(ws_id), "host": host, "port": port, "hostKey": host_key,
                         "hostFingerprint": host_fp, "key": priv_text, "pairId": pair_id, "expires": _iso(expires)}}


def set_tiers(cmd, ctx):
    ws_id = cmd.ws_id
    _record(ctx, ws_id)
    feats = _need_enabled(ctx)
    tiers = parse_set_request(_json_request(ctx))
    over = [t for t in tiers if t not in feats["tiers"]]
    if over:
        _pre("超过这台服务器安装时选的上限")
    if tiers and "task" not in tiers:
        _pre("开算力站就必须开固定任务")
    _write_policy(ctx, ws_id, tiers, feats["tiers"])
    return {"id": ws_id, "tiers": tiers, "server": feats["tiers"]}


def remove(cmd, ctx):
    """断开：删钥匙、策略设成空、结束网关（账号名下的进程）。账号留着，重新配对时不用重建；拆除这一套时才删。"""
    ws_id = cmd.ws_id
    _record(ctx, ws_id)
    p = paths(ws_id)
    had_keys = bool(_read_keys(ctx, ws_id))
    _write_keys(ctx, ws_id, [])  # 先删钥匙：新连接立刻进不来
    cur = read_policy(ctx, ws_id)
    if ctx.files.read_text(p["policy"]) is not None:
        _write_policy(ctx, ws_id, [], cur["server"])
    for f in (p["pair"], p["seen"]):
        try:
            ctx.files.remove_plain(f)
        except OSError:
            pass
    _disable_register(ctx, ws_id)
    killed = _kill_gate(ctx, ws_id)
    return {"id": ws_id, "keysRemoved": had_keys, "disconnected": killed}


def revoke_pair(cmd, ctx):
    """作废还没用的配对文件（发出去的客户安装包不想让它再能用）：删一次性钥匙和等配对的记录、关掉配对登记。
    已经配对着的电脑（长期钥匙）不动，照样在线；网关也不结束。没有等配对的就什么都不做（revoked:false）。
    正在配对的那一下：登记时要核对等配对的记录（_pending_pair），记录没了就登记不上。"""
    ws_id = cmd.ws_id
    _record(ctx, ws_id)
    p = paths(ws_id)
    keys = _read_keys(ctx, ws_id)
    had_pending = any(one_time for _line, one_time in keys) or ctx.files.read_text(p["pair"]) is not None
    if any(one_time for _line, one_time in keys):
        _write_keys(ctx, ws_id, [line for line, one_time in keys if not one_time])
    try:
        ctx.files.remove_plain(p["pair"])
    except OSError:
        _fail()
    if had_pending:
        _disable_register(ctx, ws_id)
    return {"id": ws_id, "revoked": had_pending, "paired": any(not one_time for _line, one_time in keys)}


def _kill_gate(ctx, ws_id):
    entry = _passwd(ctx.runner, account(ws_id))
    if entry is None or not entry[2].isdigit():
        return False
    return residue.kill_user(int(entry[2])) == 0


def _query_gate(path):
    """问网关（隔离区里的 pc 问的是同一个）。连不上说明算力站不在线。"""
    return computeproto.request(path, {"t": "status", "id": 1}, timeout=3.0)


def _gate_body(ctx, ws_id):
    """网关回答的状态（和 pc status 看到的一样）；套接字不在、连不上、回答不对返回 None。"""
    sock = paths(ws_id)["sock"]
    if not ctx.files.exists(sock):
        return None
    try:
        reply = _query_gate(sock)
    except (OSError, computeproto.ProtoError):
        return None
    body = reply.get("body") if isinstance(reply, dict) and reply.get("t") == "reply" else None
    return body if isinstance(body, dict) else None


_ISO_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", re.ASCII)


def _parse_iso(text):
    if not isinstance(text, str) or not _ISO_RE.match(text):
        return None
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def _count(v, hi=1 << 53):
    return isinstance(v, int) and not isinstance(v, bool) and 0 < v <= hi


def xfer_stat(v):
    """网关报的最近一次传输 {kind, bytes, ms, at}：只认这四个字段和它们的类型，不对返回 None。"""
    if not isinstance(v, dict) or v.get("kind") not in ("put", "get") or not _count(v.get("bytes")) or not _count(v.get("ms")):
        return None
    if _parse_iso(v.get("at")) is None:
        return None
    return {"kind": v["kind"], "bytes": v["bytes"], "ms": v["ms"], "at": v["at"]}


def read_seen(ctx, ws_id):
    """seen.json → {"lastOnline"?, "lastXfer"?}；读不到、读不懂的项不写。"""
    text = ctx.files.read_text(paths(ws_id)["seen"])
    try:
        data = json.loads(text) if text else {}
    except ValueError:
        data = {}
    out = {}
    if isinstance(data, dict):
        if _parse_iso(data.get("lastOnline")) is not None:
            out["lastOnline"] = data["lastOnline"]
        x = xfer_stat(data.get("lastXfer"))
        if x:
            out["lastXfer"] = x
    return out


SEEN_EVERY = 60  # 在线的套，seen.json 最多一分钟写一次（传输记录变了就马上写）


def record_seen(ctx):
    """fw-compat 每 30 秒调一次：服务器带算力站时，问每一套在线的网关，把「这时在线」和网关报的最近一次传输记进
    seen.json（离线 N 天、管理页面的连接质量靠它）。尽力而为：问不到、写不了的这次跳过。返回写了几个文件。"""
    if not _server_features(ctx)["enabled"]:
        return 0
    now = _now(ctx)
    written = 0
    for ws_id, rec in sorted(ctx.store.records().items()):
        if role.is_comm(rec) or rec["state"] in ("destroying", "destroyed"):
            continue
        body = _gate_body(ctx, ws_id)
        if not body or not body.get("online"):
            continue
        seen = read_seen(ctx, ws_id)
        new = {"lastOnline": _iso(now)}
        x = xfer_stat(body.get("last_xfer")) or seen.get("lastXfer")  # 重连以后网关还没有：留着上一次的
        if x:
            new["lastXfer"] = x
        last = _parse_iso(seen.get("lastOnline"))
        if last is not None and 0 <= (now - last).total_seconds() < SEEN_EVERY and new.get("lastXfer") == seen.get("lastXfer"):
            continue
        try:
            ctx.files.write_plain(paths(ws_id)["seen"], json.dumps(new, sort_keys=True) + "\n", 0o600)
        except OSError:
            continue
        written += 1
    return written


def status(cmd, ctx):
    ws_id = cmd.ws_id
    _record(ctx, ws_id)
    p = paths(ws_id)
    feats = _server_features(ctx)
    keys = _read_keys(ctx, ws_id)
    pol = read_policy(ctx, ws_id)
    pending = None
    raw = ctx.files.read_text(p["pair"])
    if raw:
        try:
            info = json.loads(raw)
            pending = {"expires": info.get("expires"), "pairId": info.get("pairId")}
            exp = datetime.datetime.strptime(info["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
            if exp <= _now(ctx):
                pending["expired"] = True
        except (ValueError, KeyError, TypeError):
            pending = None
    paired = any(not one_time for _line, one_time in keys)
    waiting = any(one_time for _line, one_time in keys) and pending is not None and not pending.get("expired")
    out = {"id": ws_id, "enabled": feats["enabled"], "valid": feats["valid"], "server": feats["tiers"], "set": pol["set"],
           "paired": paired, "waiting": waiting, "online": False}
    if pending:
        out["pending"] = pending
    body = _gate_body(ctx, ws_id)
    if body is not None:
        out["online"] = bool(body.get("online"))
        for k in ("effective", "station", "paused", "version", "queue", "used_mb", "limit_mb", "reason"):
            if k in body:
                out[k] = body[k]
        if out["online"]:
            # 连接质量（设计 29 十一·2.10）：网关量的
            if _count(body.get("rtt_ms"), 10 ** 7):
                out["rtt_ms"] = body["rtt_ms"]
            if _parse_iso(body.get("since")) is not None:
                out["since"] = body["since"]
            x = xfer_stat(body.get("last_xfer"))
            if x:
                out["last_xfer"] = x
    seen = read_seen(ctx, ws_id)
    if out["online"]:
        out["lastOnline"] = _iso(_now(ctx))
    elif paired and seen.get("lastOnline"):
        out["lastOnline"] = seen["lastOnline"]
    if paired and "last_xfer" not in out and seen.get("lastXfer"):
        out["last_xfer"] = seen["lastXfer"]
    return out


# ---------------------------------------------------------------- 拆除的钩子

def retire(ctx, ws_id):
    """拆除这一套：钥匙、策略、状态目录、专用账号。尽力而为，返回清不掉的。"""
    left = []
    p = paths(ws_id)
    _disable_register(ctx, ws_id)
    for f in (p["keys"], p["policy"], p["pair"], p["seen"]):
        try:
            ctx.files.remove_plain(f)
        except OSError:
            left.append(f)
    try:
        ctx.files.remove_managed(_tmpfiles_path(ws_id))
    except (OSError, UnmanagedFile):
        left.append(_tmpfiles_path(ws_id))
    if ctx.files.exists(p["run"]):
        try:
            for f in (p["sock"], p["request"], p["result"]):
                ctx.files.remove_plain(f)
            ctx.files.remove_dir(p["run"])
        except OSError:
            left.append(p["run"])
    entry = _passwd(ctx.runner, account(ws_id))
    if entry is not None:
        if entry[2].isdigit():
            residue.kill_user(int(entry[2]))
        ctx.runner.run([config.BIN["userdel"], account(ws_id)], timeout=30)
        if _passwd(ctx.runner, account(ws_id)) is not None:
            left.append("account " + account(ws_id))
    if ctx.files.exists(p["dir"]):
        try:
            ctx.files.remove_dir(p["dir"])
        except OSError:
            left.append(p["dir"])
    return left


def involved(ctx, ws_id):
    p = paths(ws_id)
    return (ctx.files.read_text(p["policy"]) is not None or ctx.files.read_text(p["keys"]) is not None
            or ctx.files.exists(p["dir"]) or ctx.files.exists(p["run"]))


ACTIONS = {"pair-file": pair_file, "set": set_tiers, "remove": remove, "revoke-pair": revoke_pair, "status": status, "register-key": register_key}


def run(cmd, ctx):
    """workspace-ctl compute pair-file|set|remove|revoke-pair|status|register-key wsNN。register-key 只给 path 单元用，不在 sudoers 里。"""
    fn = ACTIONS.get(cmd.option)
    if fn is None:
        raise UsageError("未知动作")
    return fn(cmd, ctx)
