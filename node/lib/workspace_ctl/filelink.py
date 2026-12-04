"""文件互传通道 filelink（设计 26）：让通讯区能连到它的目标工作区的文件通道（2222），单向、一个端口，
而且这把钥匙只能跑 xfer-server、只碰目标的 data/transfer/{in,out}。

和 Orca 通道（orcalink，设计 25）并列、做法照它：
- 规则：主机 wsiso 表 forward 链最前面三条带固定注释的规则，注释前缀是 workspace-mgr-filelink，端口是文件通道的 2222。
  **对账用 orcalink.reconcile**（同一个函数按记录里两种通道的开通情况一起算「要有哪些」），所以 fw-compat、定时器、重启后的补回都不用改；
- 钥匙：root 在主机上临时生成一对 ed25519，公钥以 xfer 角色登记进目标的 authorized_keys（restrict,command="xfer-server …"），
  私钥和钉住的主机公钥经 root 专用的临时文件 + LoadCredential 交给通讯区的一次性单元（wsNN-xferkey.service），写进通讯区自己的 ~/.ssh；
- 撤销：规则一删，通道立刻不通；钥匙也从目标的 authorized_keys 里删掉，通讯区手里的那份私钥作废。**可以单独撤销**，
  不影响管理员自己的 Mutagen 钥匙，也不影响 Orca 通道（设计 26 第 2.3 节）。

只认记录里的一对：通讯区创建时选定的目标不能改，命令里不接受第二个编号。
私钥不进命令行参数列表、日志、state.json、命令的输出（它只在 /run/workspace-ctl 的临时文件里，用完即删）。
所有失败只用固定文字，不转发外部命令的输出。
"""

from . import config, errors, files, orcalink, render
from .errors import CtlError, UsageError
from .runner import UnmanagedFile
from .state import derive

STEP = "文件互传通道"
_FAIL = "这一步失败"
_KEY_RESULTS = {2: "交给通讯区的钥匙或目标不对"}


def _fail(message=_FAIL):
    raise CtlError(errors.STEP_FAILED, STEP, message)


def _pre(message):
    raise CtlError(errors.PRECONDITION, STEP, message)


def _is_comm(rec):
    return (rec or {}).get("role") == config.ROLE_COMM


def comm_record(ctx, ws_id):
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if not _is_comm(rec):
        _pre("只有通讯区有文件互传通道")
    return rec


def _xfer(rec):
    return (rec or {}).get("xfer") or {"enabled": False, "keyed": False}


# ---------------------------------------------------------------- 记录里的一对

def involved(ctx, ws_id):
    """ws_id 是不是某个开通着的文件互传通道的一端（通讯区本身，或它的目标）。"""
    for rec in ctx.store.records().values():
        if _is_comm(rec) and _xfer(rec)["enabled"] and ws_id in (rec["id"], rec.get("target")):
            return True
    return False


def enabled_pairs(ctx):
    """记录里开通了、而且两边都还在的 [(通讯区记录, 目标记录)]。orcalink.reconcile 靠它算要有哪些规则。"""
    out = []
    for rec in ctx.store.records().values():
        if not _is_comm(rec) or rec["state"] == "destroyed" or not _xfer(rec)["enabled"]:
            continue
        target = orcalink.target_record(ctx, rec)
        if target is not None:
            out.append((rec, target))
    return out


# ---------------------------------------------------------------- 规则

def comment(comm_id, target_id, kind):
    """规则的注释，也是规则的身份：<前缀>-<通讯区>-<目标>-<端口>-<种类>。连字符分隔，不能用冒号（nft 命令行不加引号的字符串不许有冒号）。"""
    return "%s-%s-%s-%d-%s" % (config.FILELINK_RULE_PREFIX, comm_id, target_id, config.FILES_NS_PORT, kind)


def rules_for(comm, target):
    """这一对要有的三条规则：[(注释, nft 规则表达式的各个词)]。只放行通讯区发起、目标是目标文件通道 2222 的新连接；
    以后的包和回包两个方向各一条；目标自己发起的新连接仍然落在基线的 drop 上。"""
    ci, ti = derive(comm["id"], comm.get("user")), derive(target["id"], target.get("user"))
    port = config.FILES_NS_PORT
    return [
        (comment(comm["id"], target["id"], "new"),
         ["iifname", ci["hostVeth"], "oifname", ti["hostVeth"], "ip", "daddr", ti["nsIp"], "tcp", "dport", str(port),
          "ct", "state", "new", "accept"]),
        (comment(comm["id"], target["id"], "est-out"),
         ["iifname", ci["hostVeth"], "oifname", ti["hostVeth"], "ct", "state", "established,related", "accept"]),
        (comment(comm["id"], target["id"], "est-back"),
         ["iifname", ti["hostVeth"], "oifname", ci["hostVeth"], "ct", "state", "established,related", "accept"]),
    ]


# ---------------------------------------------------------------- add / remove

def _files_unit_on(target):
    """目标的文件通道有没有被管理员用组件开关关掉（设计 19）。老记录没有这一项就是开着。"""
    return (target.get("components") or {}).get("files", True) is not False


def add(ctx, ws_id):
    comm = comm_record(ctx, ws_id)
    target = orcalink.target_record(ctx, comm)
    if target is None:
        _pre("通讯区的目标工作区不存在，或已经拆除")
    from . import hoststatus
    if not hoststatus.check_firewall(ctx.runner)[0]:
        _pre("防火墙基线不在")
    if not _files_unit_on(target):
        _pre("目标工作区的文件通道被关掉了（组件开关），先把它打开")
    was_enabled = _xfer(comm)["enabled"]
    try:
        ctx.store.set_xfer(ws_id, enabled=True)
        result = orcalink.reconcile(ctx)
        if not result["ok"] or result["wanted"] < 1:
            _fail("规则没有加上")
    except CtlError:
        if not was_enabled:
            # 全有或全无：加到一半就撤回去（对账会删掉已经加上的规则），不留半开的通道
            ctx.store.set_xfer(ws_id, enabled=False)
            orcalink.reconcile(ctx)
        raise
    return {"id": ws_id, "target": target["id"], "enabled": True, "rules": len(rules_for(comm, target)),
            "keyed": _xfer(ctx.store.get(ws_id))["keyed"], "egress": bool(comm.get("egressType"))}


def _cleanup_run_files(ctx, ws_id):
    for prefix in (config.XFERKEY_FILE_PREFIX, config.XFERHOST_FILE_PREFIX):
        for suffix in ("", ".pub"):
            try:
                ctx.files.remove_plain(prefix + ws_id + suffix)
            except OSError:
                pass


def remove(ctx, ws_id):
    comm = comm_record(ctx, ws_id)
    # 先关记录、删规则（通道立刻不通），再删目标上登记的钥匙
    ctx.store.set_xfer(ws_id, enabled=False)
    result = orcalink.reconcile(ctx)
    removed = 0
    try:
        removed = files.remove_xfer_key(ctx, comm.get("target"), ws_id) if comm.get("target") else 0
    except (CtlError, OSError):
        _fail("规则已经撤掉，但目标上的钥匙没有删干净")
    _cleanup_run_files(ctx, ws_id)
    if result.get("table") and not result["ok"]:
        _fail("规则没有删干净")
    return {"id": ws_id, "enabled": False, "keyRemoved": removed}


# ---------------------------------------------------------------- 钥匙

def _unit_path(ws_id):
    return config.SYSTEMD_DIR + "/" + derive(ws_id)["xferKeyUnit"]


def key_unit_text(ctx, comm, target):
    template = render._load(ctx.template_dir, config.XFERKEY_UNIT_TEMPLATE)
    ti = derive(target["id"], target.get("user"))
    template = template.replace("XFERTARGET", "%s@%s" % (ti["filesUser"], ti["nsIp"]))
    # 单元在通讯区里以通讯区自己的用户运行
    return render.render_text(template, comm["id"], comm["port"], comm.get("cpus"), comm.get("memoryMB"), user=comm["user"])


def _unit_exit(ctx, unit):
    res = ctx.runner.run([config.BIN["systemctl"], "show", unit, "-p", "Result", "-p", "ExecMainStatus", "--no-pager"], timeout=15)
    if res.returncode != 0:
        return None, None
    values = dict(line.partition("=")[::2] for line in res.stdout.splitlines())
    status = values.get("ExecMainStatus", "")
    return values.get("Result"), int(status) if status.isdigit() else None


def _files_unit_running(ctx, target_id):
    from .lifecycle import _is_simple_running, systemctl_show
    return _is_simple_running(systemctl_show(ctx.runner, derive(target_id)["filesUnit"]))


def key(ctx, ws_id):
    """生成钥匙、登记公钥、把私钥交给通讯区。可以重复执行：每次换一把新的（旧的登记被替换，旧的私钥作废）。"""
    comm = comm_record(ctx, ws_id)
    if not _xfer(comm)["enabled"]:
        _pre("通道还没有开通，先执行 filelink add")
    target = orcalink.target_record(ctx, comm)
    if target is None:
        _pre("通讯区的目标工作区不存在，或已经拆除")
    if comm["state"] != "running" or target["state"] != "running":
        _pre("通讯区和它的目标工作区都要在运行")
    if not _files_unit_running(ctx, target["id"]):
        _pre("目标工作区的文件通道没有在运行")
    host_key = files.host_public_key(ctx, target["id"])
    if not host_key:
        _pre("目标工作区的文件通道还没有主机公钥")

    ti = derive(target["id"], target.get("user"))
    priv = config.XFERKEY_FILE_PREFIX + ws_id
    hosts_file = config.XFERHOST_FILE_PREFIX + ws_id
    unit_name = derive(ws_id)["xferKeyUnit"]
    unit_path = _unit_path(ws_id)
    registered = False
    delivered = False
    try:
        ctx.files.ensure_dir(config.RUN_DIR, 0o700)
        _cleanup_run_files(ctx, ws_id)  # ssh-keygen 不覆盖已有的文件
        gen = ctx.runner.run([config.BIN["ssh-keygen"], "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", priv], timeout=30)
        pub_text = ctx.files.read_text(priv + ".pub")
        if gen.returncode != 0 or not pub_text:
            _fail("没能生成钥匙")
        fp = files.register_xfer_key(ctx, target["id"], ws_id, pub_text)
        registered = True
        ctx.files.write_plain(hosts_file, "[%s]:%d %s" % (ti["nsIp"], config.FILES_NS_PORT, host_key), 0o600)
        try:
            ctx.files.write_managed(unit_path, key_unit_text(ctx, comm, target), 0o644)
        except UnmanagedFile:
            raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
        systemctl = config.BIN["systemctl"]
        if ctx.runner.run([systemctl, "daemon-reload"], timeout=60).returncode != 0:
            _fail()
        # 一次性单元：start 会等它跑完。退出码由 systemd 记下，这里只读退出码
        ctx.runner.run([systemctl, "start", unit_name], timeout=config.XFERKEY_TIMEOUT + 30)
        result, status = _unit_exit(ctx, unit_name)
        if result != "success" or status != 0:
            _fail(_KEY_RESULTS.get(status, "钥匙没有交给通讯区"))
        delivered = True
    finally:
        # 不管成功失败，私钥、主机公钥的临时文件和单元都不留
        _cleanup_run_files(ctx, ws_id)
        try:
            ctx.files.remove_managed(unit_path)
        except (OSError, UnmanagedFile):
            pass
        ctx.runner.run([config.BIN["systemctl"], "daemon-reload"], timeout=60)
        if registered and not delivered:
            # 登记了却没交出去：这把公钥没有对应的私钥在任何地方，别留着
            try:
                files.remove_xfer_key(ctx, target["id"], ws_id)
            except (CtlError, OSError):
                pass
    ctx.store.set_xfer(ws_id, keyed=True)
    return {"id": ws_id, "target": target["id"], "keyed": True, "fingerprint": fp}


# ---------------------------------------------------------------- 别的流程的钩子

def retire(ctx, ws_id):
    """通讯区或目标被拆除（destroy）：撤掉和它有关的所有文件互传通道（规则、目标上的钥匙），记录里关掉。
    尽力而为，返回撤掉几个通道。"""
    count = 0
    for rec in list(ctx.store.records().values()):
        if not _is_comm(rec) or ws_id not in (rec["id"], rec.get("target")):
            continue
        if not _xfer(rec)["enabled"] and rec["id"] != ws_id:
            continue
        try:
            ctx.store.set_xfer(rec["id"], enabled=False)
        except CtlError:
            pass
        count += 1
        if rec.get("target") and rec["target"] != ws_id:
            try:
                files.remove_xfer_key(ctx, rec["target"], rec["id"])
            except (CtlError, OSError):
                pass
    orcalink.reconcile(ctx)
    return count


# ---------------------------------------------------------------- 命令入口

def run(cmd, ctx):
    """workspace-ctl filelink add|remove|key <通讯区>。"""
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
    if action == "key":
        return key(ctx, cmd.ws_id)
    raise UsageError("未知动作")
