"""Orca 通道 orcalink（设计 25）：让通讯区能连到它的目标工作区的 Orca 端口，单向、一个端口，别的都不通。

四件事：
- 规则：主机 wsiso 表的 forward 链最前面插三条带固定注释的规则（reconcile 按记录对账：缺的补、多的删）；
- 转发：通讯区命名空间里的 wsNN-orcalink.service（workspace-proxy），把 127.0.0.1:<端口> 转到目标的 Orca；
- 配对：取目标的配对链接，经 root 专用的临时文件和 LoadCredential 交给通讯区的一次性单元，执行 orca environment add；
- 生命周期：通讯区或目标启动、停止、换端口、拆除时跟着维护（lifecycle、setport、destroy 调这里）。

只认记录里的一对：通讯区创建时选定的目标（target）不能改，命令里不接受第二个编号，所以不能用它把通讯区接到任意别的套。
规则的身份就是注释（里面有通讯区、目标、端口、种类）：只有 root 写这些规则，端口变了注释就变，旧的被当成多余的删掉、新的补上。
规则只在运行时：重启主机、重载 wsiso 表后就没了（通道关着），要等 fw-compat（网络单元启动时、每 30 秒的定时器）按记录补回——
故意的，宁可通道晚一点通，不让规则在没人管的时候留着。

配对链接**不进**命令行参数列表（workspace-ctl 的、systemctl 的）、日志、state.json、命令的输出；见设计 25 第 7.2 节。
所有失败只用固定文字，不转发外部命令的输出。
"""

from . import compat, config, errors, render
from .errors import CtlError, UsageError
from .runner import UnmanagedFile
from .state import derive

STEP = "Orca 通道"
_FAIL = "这一步失败"
_PAIR_RESULTS = {
    2: "配对凭据不对",
    3: "通讯区里还没有 orca 命令行（先启动一次通讯区里的 Orca）",
}


def _fail(message=_FAIL):
    raise CtlError(errors.STEP_FAILED, STEP, message)


def _pre(message):
    raise CtlError(errors.PRECONDITION, STEP, message)


def _systemctl(ctx, *args, timeout=60, ok=(0,)):
    res = ctx.runner.run([config.BIN["systemctl"], *args], timeout=timeout)
    if res.returncode not in ok:
        _fail()
    return res


# ---------------------------------------------------------------- 记录里的一对

def _is_comm(rec):
    return (rec or {}).get("role") == config.ROLE_COMM


def comm_record(ctx, ws_id):
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if not _is_comm(rec):
        _pre("只有通讯区有 Orca 通道")
    return rec


def target_record(ctx, comm):
    """通讯区记录里的目标；不存在、不是工作区、已拆除返回 None。"""
    target = ctx.store.get(comm.get("target"))
    if target is None or _is_comm(target) or target["state"] == "destroyed":
        return None
    return target


def involved(ctx, ws_id):
    """ws_id 是不是某个开通着的通道的一端（通讯区本身，或它的目标）。别的流程（拆除、换端口）靠它决定要不要碰通道。"""
    for rec in ctx.store.records().values():
        if _is_comm(rec) and (rec.get("link") or {}).get("enabled") and ws_id in (rec["id"], rec.get("target")):
            return True
    return False


def enabled_pairs(ctx):
    """记录里开通了、而且两边都还在的 [(通讯区记录, 目标记录)]。"""
    out = []
    for rec in ctx.store.records().values():
        if not _is_comm(rec) or rec["state"] == "destroyed" or not (rec.get("link") or {}).get("enabled"):
            continue
        target = target_record(ctx, rec)
        if target is not None:
            out.append((rec, target))
    return out


# ---------------------------------------------------------------- 规则

def comment(comm_id, target_id, port, kind):
    """规则的注释，也是规则的身份。用连字符分隔，不能用冒号：nft 命令行里不加引号的字符串不许有冒号
    （真 nft 1.0.2 报 syntax error，2026-11-16 在私有网络命名空间里实测）。"""
    return "%s-%s-%s-%d-%s" % (config.ORCALINK_RULE_PREFIX, comm_id, target_id, port, kind)


def rules_for(comm, target):
    """这一对要有的三条规则：[(注释, nft 规则表达式的各个词)]。

    new：只放行通讯区发起、目标是目标工作区 Orca 端口的新连接；
    est-out / est-back：这条连接以后的包和回包，两个方向各一条。目标工作区自己发起的新连接仍然落在基线的 drop 上。"""
    ci, ti = derive(comm["id"], comm.get("user")), derive(target["id"], target.get("user"))
    port = target["port"]
    return [
        (comment(comm["id"], target["id"], port, "new"),
         ["iifname", ci["hostVeth"], "oifname", ti["hostVeth"], "ip", "daddr", ti["nsIp"], "tcp", "dport", str(port),
          "ct", "state", "new", "accept"]),
        (comment(comm["id"], target["id"], port, "est-out"),
         ["iifname", ci["hostVeth"], "oifname", ti["hostVeth"], "ct", "state", "established,related", "accept"]),
        (comment(comm["id"], target["id"], port, "est-back"),
         ["iifname", ti["hostVeth"], "oifname", ci["hostVeth"], "ct", "state", "established,related", "accept"]),
    ]


def current_rules(ctx):
    """(表在不在, {注释: [句柄]})。读不出来返回 None。只看 inet wsiso forward 链里注释带我们前缀的规则。"""
    items = compat._items(ctx)
    if items is None:
        return None
    exists = False
    have = {}
    # 两种通道的规则同一条链、同一套对账：Orca 通道（设计 25）和文件互传通道（设计 26）
    prefixes = (config.ORCALINK_RULE_PREFIX + "-", config.FILELINK_RULE_PREFIX + "-")
    for item in items:
        if not isinstance(item, dict):
            continue
        table = item.get("table")
        if isinstance(table, dict) and (table.get("family"), table.get("name")) == (config.NFT_FAMILY, config.NFT_TABLE):
            exists = True
        rule = item.get("rule")
        if not isinstance(rule, dict):
            continue
        if (rule.get("family"), rule.get("table"), rule.get("chain")) != (config.NFT_FAMILY, config.NFT_TABLE, config.ORCALINK_NFT_CHAIN):
            continue
        text = rule.get("comment")
        if isinstance(text, str) and text.startswith(prefixes):
            have.setdefault(text, []).append(rule.get("handle"))
    return exists, have


def reconcile(ctx):
    """让链里的规则和记录一致。返回 {ok, table, wanted, added, removed}；读不出来或表不在就什么也不动。
    失败只是没做成，不抛错：它由定时器反复调用，也在 start 等流程里顺手调，不能拦着别的事。"""
    state = current_rules(ctx)
    if state is None:
        return {"ok": False, "table": None, "wanted": 0, "added": 0, "removed": 0}
    exists, have = state
    from . import filelink
    wanted = {}
    for comm, target in enabled_pairs(ctx):
        for text, expr in rules_for(comm, target):
            wanted[text] = expr
    for comm, target in filelink.enabled_pairs(ctx):
        for text, expr in filelink.rules_for(comm, target):
            wanted[text] = expr
    if not exists:
        return {"ok": not wanted, "table": False, "wanted": len(wanted), "added": 0, "removed": 0}
    removed = added = failed = 0
    for text, handles in have.items():
        # 不要的整条删；要的只留第一条（重复加过的删掉多余的）
        extra = handles if text not in wanted else handles[1:]
        for handle in extra:
            if type(handle) is not int:
                failed += 1
                continue
            res = ctx.runner.run([config.BIN["nft"], "delete", "rule", config.NFT_FAMILY, config.NFT_TABLE,
                                  config.ORCALINK_NFT_CHAIN, "handle", str(handle)], timeout=30)
            if res.returncode == 0:
                removed += 1
            else:
                failed += 1
    for text, expr in wanted.items():
        if text in have:
            continue
        res = ctx.runner.run([config.BIN["nft"], "insert", "rule", config.NFT_FAMILY, config.NFT_TABLE,
                              config.ORCALINK_NFT_CHAIN, *expr, "comment", text], timeout=30)
        if res.returncode == 0:
            added += 1
        else:
            failed += 1
    return {"ok": failed == 0, "table": True, "wanted": len(wanted), "added": added, "removed": removed}


# ---------------------------------------------------------------- 转发单元

def _unit_path(ws_id):
    return config.SYSTEMD_DIR + "/" + derive(ws_id)["linkUnit"]


def _pair_unit_path(ws_id):
    return config.SYSTEMD_DIR + "/" + derive(ws_id)["pairUnit"]


def link_unit_text(ctx, comm, target):
    """通讯区命名空间里的转发单元：127.0.0.1:<目标端口> → <目标地址>:<目标端口>。"""
    template = render._load(ctx.template_dir, config.ORCALINK_UNIT_TEMPLATE)
    template = template.replace("ORCAHOST", target["nsIp"]).replace("ORCATCP", str(target["port"]))
    return render.render_text(template, comm["id"], comm["port"], comm.get("cpus"), comm.get("memoryMB"), user=comm["user"])


def _write_unit(ctx, comm, target):
    """写（或补写）转发单元。返回有没有变。同名文件不是本系统生成的就失败，不覆盖。"""
    path = _unit_path(comm["id"])
    text = link_unit_text(ctx, comm, target)
    if ctx.files.read_text(path) == text:
        return False
    try:
        ctx.files.write_managed(path, text, 0o644)
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        _fail()
    return True


def _drop_unit(ctx, ws_id):
    """停、停用、删转发单元（都尽力：不存在也行）。"""
    unit = derive(ws_id)["linkUnit"]
    _systemctl(ctx, "stop", unit, ok=(0, 5))
    _systemctl(ctx, "disable", unit, ok=(0, 1, 5))
    try:
        ctx.files.remove_managed(_unit_path(ws_id))
    except (OSError, UnmanagedFile):
        pass   # 不是我们写的文件不删（也不让它盖住原来的错误）
    _systemctl(ctx, "daemon-reload")


def _forwarder_active(ctx, ws_id):
    res = ctx.runner.run([config.BIN["systemctl"], "show", derive(ws_id)["linkUnit"], "-p", "ActiveState", "-p", "SubState",
                          "--no-pager"], timeout=15)
    if res.returncode != 0:
        return False
    values = dict(line.partition("=")[::2] for line in res.stdout.splitlines())
    return values.get("ActiveState") == "active" and values.get("SubState") == "running"


def ensure_forwarder(ctx, ws_id):
    """通讯区 start 用：开通了就把转发单元补齐、起来、再对账。**不拦着**通讯区启动：失败只返回 False。"""
    rec = ctx.store.get(ws_id)
    if not _is_comm(rec) or not (rec.get("link") or {}).get("enabled"):
        return None
    target = target_record(ctx, rec)
    if target is None:
        return False
    try:
        if _write_unit(ctx, rec, target):
            _systemctl(ctx, "daemon-reload")
        _systemctl(ctx, "enable", derive(ws_id)["linkUnit"], timeout=30)
        _systemctl(ctx, "start", derive(ws_id)["linkUnit"])
    except CtlError:
        reconcile(ctx)
        return False
    reconcile(ctx)
    return _forwarder_active(ctx, ws_id)


def stop_forwarder(ctx, ws_id):
    """通讯区 stop 用：停转发（规则留着，由记录决定）。没开通的什么都不做。"""
    rec = ctx.store.get(ws_id)
    if not _is_comm(rec) or not (rec.get("link") or {}).get("enabled"):
        return
    _systemctl(ctx, "stop", derive(ws_id)["linkUnit"], ok=(0, 5))


# ---------------------------------------------------------------- add / remove

def add(ctx, ws_id):
    comm = comm_record(ctx, ws_id)
    target = target_record(ctx, comm)
    if target is None:
        _pre("通讯区的目标工作区不存在，或已经拆除")
    from . import hoststatus
    if not hoststatus.check_firewall(ctx.runner)[0]:
        _pre("防火墙基线不在")
    was_enabled = (comm.get("link") or {}).get("enabled", False)
    try:
        if _write_unit(ctx, comm, target):
            _systemctl(ctx, "daemon-reload")
        _systemctl(ctx, "enable", derive(ws_id)["linkUnit"], timeout=30)
        ctx.store.set_link(ws_id, enabled=True)
        result = reconcile(ctx)
        if not result["ok"] or result["wanted"] < 1:
            _fail("规则没有加上")
    except CtlError:
        if not was_enabled:
            # 全有或全无：加到一半就撤回去（对账会删掉已经加上的规则），不留半开的通道
            ctx.store.set_link(ws_id, enabled=False)
            reconcile(ctx)
            _drop_unit(ctx, ws_id)
        raise
    forwarder = False
    if comm["state"] == "running":
        try:
            _systemctl(ctx, "start", derive(ws_id)["linkUnit"])
            forwarder = _forwarder_active(ctx, ws_id)
        except CtlError:
            forwarder = False
    return {"id": ws_id, "target": target["id"], "enabled": True, "rules": result["wanted"], "forwarder": forwarder,
            "egress": bool(comm.get("egressType"))}


def remove(ctx, ws_id):
    comm = comm_record(ctx, ws_id)
    # 先关记录、删规则（通道立刻不通），再停转发、删单元
    ctx.store.set_link(ws_id, enabled=False)
    result = reconcile(ctx)
    _drop_unit(ctx, ws_id)
    try:
        ctx.files.remove_plain(config.ORCAPAIR_FILE_PREFIX + ws_id)
    except OSError:
        pass
    if result.get("table") and not result["ok"]:
        _fail("规则没有删干净")
    return {"id": ws_id, "enabled": False, "removed": result["removed"]}


# ---------------------------------------------------------------- 配对

def pair_unit_text(ctx, comm, target):
    template = render._load(ctx.template_dir, config.ORCAPAIR_UNIT_TEMPLATE)
    template = template.replace("ORCATARGETID", target["id"])
    return render.render_text(template, comm["id"], comm["port"], comm.get("cpus"), comm.get("memoryMB"), user=comm["user"])


def _unit_exit(ctx, unit):
    res = ctx.runner.run([config.BIN["systemctl"], "show", unit, "-p", "Result", "-p", "ExecMainStatus", "--no-pager"], timeout=15)
    if res.returncode != 0:
        return None, None
    values = dict(line.partition("=")[::2] for line in res.stdout.splitlines())
    status = values.get("ExecMainStatus", "")
    return values.get("Result"), int(status) if status.isdigit() else None


def pair(ctx, ws_id):
    from . import lifecycle
    from .validate import Command
    comm = comm_record(ctx, ws_id)
    if not (comm.get("link") or {}).get("enabled"):
        _pre("通道还没有开通，先执行 orcalink add")
    target = target_record(ctx, comm)
    if target is None:
        _pre("通讯区的目标工作区不存在，或已经拆除")
    if comm["state"] != "running" or target["state"] != "running":
        _pre("通讯区和它的目标工作区都要在运行")
    if not _forwarder_active(ctx, ws_id):
        _pre("通讯区里的转发没有在运行")
    # 取目标的配对链接：和 link 同一段代码（journal、解码核对、只认目标自己的回环地址）。取不到就停，不猜
    text = lifecycle.link(Command("link", target["id"]), ctx)
    if not text.pairing:
        _fail("目标工作区没有可用的配对链接")

    pair_file = config.ORCAPAIR_FILE_PREFIX + ws_id
    unit_name = derive(ws_id)["pairUnit"]
    unit_path = _pair_unit_path(ws_id)
    try:
        ctx.files.ensure_dir(config.RUN_DIR, 0o700)
        ctx.files.write_plain(pair_file, text.pairing, 0o600)
        try:
            ctx.files.write_managed(unit_path, pair_unit_text(ctx, comm, target), 0o644)
        except UnmanagedFile:
            raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
        _systemctl(ctx, "daemon-reload")
        # 一次性单元：start 会等它跑完。退出码由 systemd 记下，这里只读退出码
        ctx.runner.run([config.BIN["systemctl"], "start", unit_name], timeout=config.ORCAPAIR_TIMEOUT + 30)
        result, status = _unit_exit(ctx, unit_name)
    finally:
        # 不管成功失败，凭据文件和单元都不留
        for cleanup in (lambda: ctx.files.remove_plain(pair_file), lambda: ctx.files.remove_managed(unit_path)):
            try:
                cleanup()
            except (OSError, UnmanagedFile):
                pass
        ctx.runner.run([config.BIN["systemctl"], "daemon-reload"], timeout=60)
    if result != "success" or status != 0:
        _fail(_PAIR_RESULTS.get(status, "配对没有成功"))
    ctx.store.set_link(ws_id, paired=True)
    return {"id": ws_id, "target": target["id"], "paired": True}


# ---------------------------------------------------------------- 别的流程的钩子

def target_port_changed(ctx, target_id):
    """目标换了端口（set-port）：指向它的、开通了的通讯区重写转发单元、重启它，配对作废，规则按新端口对账。
    返回受影响的通讯区编号。尽力而为：失败不拦着 set-port，定时器和下次 start 会补。"""
    touched = []
    for comm, target in enabled_pairs(ctx):
        if target["id"] != target_id:
            continue
        touched.append(comm["id"])
        try:
            ctx.store.set_link(comm["id"], paired=False)
            if _write_unit(ctx, comm, target):
                _systemctl(ctx, "daemon-reload")
            if comm["state"] == "running":
                _systemctl(ctx, "restart", derive(comm["id"], comm.get("user"))["linkUnit"])
        except CtlError:
            pass
    reconcile(ctx)
    return touched


def retire(ctx, ws_id):
    """通讯区或目标被拆除（destroy）：撤掉和它有关的所有通道（规则、转发单元），记录里关掉。尽力而为，返回撤掉几个通道。"""
    count = 0
    for rec in ctx.store.records().values():
        if not _is_comm(rec) or ws_id not in (rec["id"], rec.get("target")):
            continue
        if not (rec.get("link") or {}).get("enabled") and rec["id"] != ws_id:
            continue
        try:
            ctx.store.set_link(rec["id"], enabled=False)
        except CtlError:
            pass
        count += 1
        try:
            _drop_unit(ctx, rec["id"])
        except CtlError:
            pass
    reconcile(ctx)
    return count


# ---------------------------------------------------------------- 命令入口

def run(cmd, ctx):
    """workspace-ctl orcalink add|remove|pair <通讯区>。"""
    action = cmd.option
    if action in ("add", "remove"):
        out = add(ctx, cmd.ws_id) if action == "add" else remove(ctx, cmd.ws_id)
        # 这个通讯区配了代理出口时，出口规则里放行的通道跟着变：马上换上，不等 fw-compat 的 30 秒（尽力而为）
        from . import egress
        try:
            egress.reassert(ctx)
        except Exception:  # noqa: BLE001
            pass
        return out
    if action == "pair":
        return pair(ctx, cmd.ws_id)
    raise UsageError("未知动作")
