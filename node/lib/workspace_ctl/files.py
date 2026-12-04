"""文件通道：每套一个以专用用户 wsNNf 身份运行的 sshd，给本机的 Mutagen、sftp、rsync 用。

设计见 docs/02-设计/14-文件同步设计.md（第十一节是 2026-11-08 的隔离收紧 4）。要点：
- sshd 是普通用户权限（不是 root），跑在这一套自己的网络命名空间和沙箱里（wsNN-files.service），只监听 10.200.N.2:2222；
  服务器上没有新的对外监听，管理员经 root 的 ssh 用 ProxyJump 连过来。
- 不以 wsNN 运行：同一个用户的进程能被工作区看到，还能经 /proc/<pid>/root 读到主机私钥和授权公钥（真机实测）。
  wsNNf 是另一个 uid，ProtectProc=invisible 把它藏起来；它只看得见 /home/wsNN/data，两边都能读写靠 data 上的 ACL，
  ACL 由 wsNN-acl.service 以 wsNN 自己的身份设（root 不碰工作区的目录树；唯一的例外是把 root 传进来的文件
  交还给 wsNN 的 ws-home-owner.service，见设计 14 第十二节）。
- 配置、主机密钥、授权公钥放在 root 专用目录 /etc/workspace-mgr/ssh/wsNN，单元里只读绑定到 /run/ws-files：工作区里的进程改不了授权公钥。
- 只用密钥。set-sshkey 从标准输入收一行公钥，严格检查后加上「禁止转发」的前缀再写入；用户给的选项一律不要，注释一律写成 key。
- 工作区启动时尽力把它起来（start），失败不影响工作区本身；停止时一起停（stop）。老的工作区没有这些单元，启动时补写。
- 主机密钥由 ssh-keygen 在第一次需要时生成，之后固定；属主不是 wsNNf（老版本以 wsNN 运行时那把，已经能被读到）就重新生成。
  它的公钥和指纹在 status 里给出，本机可以直接钉住，不用「首次信任」。
"""

import base64
import hashlib
import re

from . import config, errors, render, resources
from .errors import CtlError, UsageError
from .provision import _ensure_no_sudo, _passwd
from .runner import UnmanagedFile
from .state import derive, derive_for

STEP = "文件通道"
_BAD = "公钥不合法"
SSHD_CONFIG = "sshd_config"
HOST_KEY = "host_ed25519"
HOST_PUB = "host_ed25519.pub"
AUTHORIZED = "authorized_keys"
_OPTIONS = "no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc"
_KEY_TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521")
_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,1600}={0,2}", re.ASCII)
_FPR_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}", re.ASCII)
_HEADER = config.MANAGED_MARKER + "\n# 授权公钥（由 workspace-ctl set-sshkey 维护，不要手工改）\n"
_COMMENT = "key"  # 注释一律是它：用户给的注释（常见的是「用户名@电脑名」）不写进来
# 通讯区的文件互传钥匙（设计 26）：角色 xfer。注释是 xfer-<通讯区编号>，前缀不是 _OPTIONS 而是
# restrict,command="<xfer-server> <交换目录>"：不管客户端要执行什么，跑的都是 xfer-server。restrict 一次关掉转发、pty、rc。
_XFER_COMMENT = re.compile(r"xfer-(ws0[1-8])")
_SHELL = "/bin/bash"  # Mutagen、sftp、rsync 都要经登录 shell 执行命令
# 文件通道的三个单元：sshd、设 ACL 的一次性单元、每 5 分钟触发它的定时器
_UNITS = (
    ("wsNN-files.service", "filesUnit"),
    ("wsNN-acl.service", "aclUnit"),
    ("wsNN-acl.timer", "aclTimer"),
)


def _paths(info):
    base = info["sshDir"]
    return {
        "dir": base,
        "config": "%s/%s" % (base, SSHD_CONFIG),
        "hostkey": "%s/%s" % (base, HOST_KEY),
        "hostpub": "%s/%s" % (base, HOST_PUB),
        "keys": "%s/%s" % (base, AUTHORIZED),
    }


def fingerprint(blob):
    """OpenSSH 的 SHA256 指纹写法：SHA256: 加上无填充的 base64。"""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def _bad():
    raise UsageError(_BAD)


# ---------------------------------------------------------------- 公钥

def parse_key(text):
    """一行公钥 → (类型, base64, 注释, 指纹)。任何不对都是同一句固定的话，不回显原文。

    只收单行、类型在白名单里、base64 解开后第一个字段和类型相同。用户写在前面的选项（command=、from= 等）不接受：
    这一行的开头不是密钥类型就拒绝。注释不管写了什么都换成固定的 key（注释里常有用户名和电脑名）。"""
    if not isinstance(text, str):
        _bad()
    raw = text.strip()
    if not raw or len(raw.encode("utf-8", "replace")) > config.FILES_MAX_REQUEST_BYTES or "\n" in raw or "\r" in raw:
        _bad()
    parts = raw.split(None, 2)
    if len(parts) < 2 or parts[0] not in _KEY_TYPES or not _B64_RE.fullmatch(parts[1]):
        _bad()
    kind, b64 = parts[0], parts[1]
    try:
        blob = base64.b64decode(b64, validate=True)
    except ValueError:
        _bad()
    if len(blob) < 4:
        _bad()
    name_len = int.from_bytes(blob[:4], "big")
    if blob[4:4 + name_len] != kind.encode("ascii") or len(blob) <= 4 + name_len:
        _bad()
    return kind, b64, _COMMENT, fingerprint(blob)


def xfer_comment(comm_id):
    return "xfer-" + comm_id


def _xfer_options(info):
    """通讯区钥匙的选项：固定写成这样，交换目录在这一套的 data 下。用户给的选项一律不要。"""
    root = "%s/%s/%s" % (info["home"], config.FILES_DEFAULT_DIR, config.XFER_DIR)
    return 'restrict,command="%s %s"' % (config.XFER_BIN, root)


def _read_keys(ctx, info):
    """授权文件里已登记的：[(类型, base64, 注释, 指纹)]。读不懂的行丢掉（不是我们写的）。
    xfer 角色的行必须正好是我们写的那种选项，否则丢掉（手工改过的、指向别的程序的，不认）。"""
    text = ctx.files.read_text(_paths(info)["keys"]) or ""
    keys = []
    xfer_prefix = _xfer_options(info) + " "
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if line.startswith(xfer_prefix):
            fields = line[len(xfer_prefix):].split()
            if len(fields) != 3 or _XFER_COMMENT.fullmatch(fields[2]) is None:
                continue
            try:
                kind, b64, _comment, fp = parse_key(" ".join(fields[:2]))
            except UsageError:
                continue
            keys.append((kind, b64, fields[2], fp))
            continue
        fields = line.split(None, 3)
        if len(fields) < 3 or fields[0] != _OPTIONS:
            continue
        try:
            keys.append(parse_key(" ".join(fields[1:])))
        except UsageError:
            continue
    return keys


def _keys_text(keys, info):
    lines = ["%s %s %s %s" % (_xfer_options(info) if comment != _COMMENT else _OPTIONS, kind, b64, comment)
             for kind, b64, comment, _fp in keys]
    return _HEADER + "".join(line + "\n" for line in lines)


# ---------------------------------------------------------------- 文件

def _write(ctx, path, text, mode):
    try:
        ctx.files.write_managed(path, text, mode)
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")


def _fail():
    raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")


def _ensure_user(ctx, info):
    """文件通道的专用用户 wsNNf 和它的家目录（Mutagen 的代理程序装在这里）。已有就核对。返回 (wsNNf 的 uid, wsNN 的 uid)。

    useradd 的退出码不可信（见 provision.py），以 getent 为准。家目录是 useradd 建的，属主就是 wsNNf；
    上一级 FILES_HOME_DIR 是 root 的，以 wsNN 运行的单元都看不到它（InaccessiblePaths）。"""
    user, home = info["filesUser"], info["filesHome"]
    owner = _passwd(ctx.runner, info["user"])
    if owner is None or not owner[2].isdigit():
        _fail()
    try:
        ctx.files.ensure_dir(config.FILES_HOME_DIR, 0o755)
    except OSError:
        _fail()
    existing = _passwd(ctx.runner, user)
    if existing is None:
        ctx.runner.run([
            config.BIN["useradd"], "--system", "--user-group", "--create-home", "--home-dir", home,
            "--shell", _SHELL, user,
        ], timeout=30)
        existing = _passwd(ctx.runner, user)
    if existing is None or existing[5] != home or existing[6] != _SHELL:
        _fail()
    if not existing[2].isdigit() or int(existing[2]) == 0 or existing[2] == owner[2]:
        _fail()
    uid = int(existing[2])
    if ctx.runner.run([config.BIN["passwd"], "-l", user], timeout=15).returncode != 0:
        _fail()
    _ensure_no_sudo(ctx, user)
    if ctx.files.dir_owner(home) != uid:
        _fail()
    try:
        ctx.files.chmod_dir_nofollow(home, 0o700, chown_root=False)
    except OSError:
        _fail()
    return uid, int(owner[2])


def _ensure_host_key(ctx, ws_id, info, paths, uid):
    """主机私钥归 wsNNf、0600：非 root 的 sshd 只认自己拥有的私钥；单元里是只读绑定，它自己也改不了。
    属主不是 wsNNf 就删掉重新生成：没有；老版本的那把（属主 wsNN，工作区能经 /proc 读到，当作泄露了）；
    上次生成后没改成属主。所以本机要重新钉一次主机公钥（files-info 给新的）。"""
    if ctx.files.file_owner(paths["hostkey"]) == uid:
        return
    try:
        ctx.files.remove_plain(paths["hostkey"])
        ctx.files.remove_plain(paths["hostpub"])  # 不删的话 ssh-keygen 会问要不要覆盖
    except OSError:
        _fail()
    gen = ctx.runner.run(
        [config.BIN["ssh-keygen"], "-q", "-t", "ed25519", "-N", "", "-C", "workspace-mgr-" + ws_id, "-f", paths["hostkey"]],
        timeout=30,
    )
    if gen.returncode != 0:
        _fail()
    user = info["filesUser"]
    if ctx.runner.run([config.BIN["chown"], "%s:%s" % (user, user), paths["hostkey"]], timeout=15).returncode != 0:
        _fail()


def _prepare(ctx, ws_id, rec):
    """目录、专用用户、sshd 配置、授权文件（不丢已有的公钥）、主机密钥。可以重复执行。返回 (info, paths, wsNN 的 uid)。"""
    info = derive_for(ctx, ws_id)
    paths = _paths(info)
    try:
        ctx.files.ensure_dir(config.SSH_DIR, 0o750)
        ctx.files.ensure_dir(paths["dir"], 0o755)
    except OSError:
        _fail()
    uid, ws_uid = _ensure_user(ctx, info)
    text = render.render_template(
        ctx.template_dir, "files-sshd.conf", ws_id, rec["port"], resources.cpus_of(rec), resources.memory_of(rec), user=rec["user"],
    )
    _write(ctx, paths["config"], text, 0o644)
    # 授权文件按规范的写法重写：老版本留下的注释（用户名@电脑名）、不是我们写的行，都在这里去掉
    current = ctx.files.read_text(paths["keys"])
    wanted = _keys_text([] if current is None else _read_keys(ctx, info), info)
    if current != wanted:
        _write(ctx, paths["keys"], wanted, 0o644)
    _ensure_host_key(ctx, ws_id, info, paths, uid)
    return info, paths, ws_uid


def _units_changed(ctx, ws_id, rec, info):
    changed = False
    for template, key in _UNITS:
        text = render.render_template(
            ctx.template_dir, template, ws_id, rec["port"], resources.cpus_of(rec), resources.memory_of(rec), user=rec["user"],
        )
        path = config.SYSTEMD_DIR + "/" + info[key]
        if ctx.files.read_text(path) != text:
            _write(ctx, path, text, 0o644)
            changed = True
    return changed


def _data_ok(ctx, info, ws_uid):
    """同步目录是真目录、属主是 wsNN、不是符号链接：wsNN-files.service 的 BindPaths 会跟随符号链接。"""
    return ctx.files.dir_owner(info["home"] + "/" + config.FILES_DEFAULT_DIR) == ws_uid


def start(ctx, ws_id, rec):
    """工作区启动时尽力把文件通道起来。任何失败都不抛出（它是附加功能，不能让工作区起不来）。返回是否成功。

    ACL 单元不等它跑完（--no-block）：第一次要处理整个 data，文件多时慢；它没跑完之前同步会报没有权限，Mutagen 自己重试。"""
    systemctl = config.BIN["systemctl"]
    try:
        info, _paths_, ws_uid = _prepare(ctx, ws_id, rec)
        if _units_changed(ctx, ws_id, rec, info):
            ctx.runner.run([systemctl, "daemon-reload"], timeout=60)
        if not _data_ok(ctx, info, ws_uid):
            return False
        ctx.runner.run([systemctl, "enable", info["filesUnit"], info["aclTimer"]], timeout=30)
        ctx.runner.run([systemctl, "start", "--no-block", info["aclUnit"]], timeout=30)
        ctx.runner.run([systemctl, "start", info["aclTimer"]], timeout=30)
        return ctx.runner.run([systemctl, "start", info["filesUnit"]], timeout=60).returncode == 0
    except (CtlError, OSError):
        return False


def stop(ctx, ws_id):
    """停止并停用（文件通道、ACL 的定时器和单元）。单元不存在（老的工作区）不算失败，所以一个一个来。"""
    info = derive_for(ctx, ws_id)
    systemctl = config.BIN["systemctl"]
    for unit in (info["filesUnit"], info["aclTimer"]):
        for verb in ("stop", "disable"):
            ctx.runner.run([systemctl, verb, unit], timeout=60)
    ctx.runner.run([systemctl, "stop", info["aclUnit"]], timeout=60)


def remove_files(ctx, info):
    """拆除：删这一套的配置、主机密钥、授权公钥和目录。本来就没有不算失败。"""
    paths = _paths(info)
    for name in ("config", "hostkey", "hostpub", "keys"):
        ctx.files.remove_plain(paths[name])
    try:
        ctx.files.remove_dir(paths["dir"])
    except OSError:
        pass


def remove_user(ctx, info):
    """拆除：删专用用户 wsNNf 和它的家目录（里面只有 Mutagen 的代理程序）。没有不算失败。
    userdel 的退出码不可信，以 getent 和家目录还在不在为准。"""
    user = info["filesUser"]
    if _passwd(ctx.runner, user) is not None:
        ctx.runner.run([config.BIN["userdel"], "-r", user], timeout=30)
        if _passwd(ctx.runner, user) is not None:
            raise CtlError(errors.STEP_FAILED, "删除用户", "这一步失败")
    if ctx.files.is_dir_nofollow(info["filesHome"]):
        raise CtlError(errors.STEP_FAILED, "删除用户", "这一步失败")


# ---------------------------------------------------------------- 现场

def _host_pub(ctx, paths):
    text = ctx.files.read_text(paths["hostpub"])
    if not text:
        return None
    fields = text.split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        return None
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except ValueError:
        return None
    return {"type": fields[0], "key": "%s %s" % (fields[0], fields[1]), "fingerprint": fingerprint(blob)}


def status(ctx, rec, info, unit_state, listening):
    """给 status 和 files-info 的现场。unit_state 是 systemctl show 的结果（dict），listening 是命名空间里 2222 的监听列表。"""
    from .lifecycle import _is_simple_running
    paths = _paths(info)
    active = _is_simple_running(unit_state)
    keys = _read_keys(ctx, info)
    return {
        "unit": {
            "name": info["filesUnit"],
            "active": unit_state.get("ActiveState") or "unknown",
            "sub": unit_state.get("SubState") or "unknown",
            "present": bool(ctx.files.is_regular_file(config.SYSTEMD_DIR + "/" + info["filesUnit"])),
        },
        "ok": bool(active and listening),
        "address": info["nsIp"],
        "port": config.FILES_NS_PORT,
        "user": info["filesUser"],  # SSH 登录用的用户（文件通道的专用用户）
        "workspaceUser": info["user"],  # 同步目录是 /home/<workspaceUser>/<syncDir>
        "syncDir": config.FILES_DEFAULT_DIR,  # 相对这一套的家目录；不把路径放进 status
        "keys": [{"fingerprint": fp, "comment": comment} for _kind, _b64, comment, fp in keys],
        "hostKey": _host_pub(ctx, paths),
    }


# ---------------------------------------------------------------- 命令

def _guard(ctx, ws_id):
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if rec["state"] in ("destroyed", "destroying", "allocating"):
        raise CtlError(errors.PRECONDITION, "状态", "当前状态不能设置文件通道")
    return rec


def snapshot(ctx, ws_id, rec):
    from .lifecycle import _listen_strings, systemctl_show
    info = derive_for(ctx, ws_id)
    shown = systemctl_show(ctx.runner, info["filesUnit"])
    listening = _listen_strings(ctx, config.FILES_NS_PORT, netns=info["netns"])
    return status(ctx, rec, info, shown, listening)


def set_sshkey(cmd, ctx):
    ws_id = cmd.ws_id
    rec = _guard(ctx, ws_id)
    kind, b64, comment, fp = parse_key(ctx.read_request(config.FILES_MAX_REQUEST_BYTES))
    with ctx.store.id_lock(ws_id):
        info, _paths_, _uid = _prepare(ctx, ws_id, rec)
        keys = [k for k in _read_keys(ctx, info) if k[3] != fp]
        if len(keys) >= config.FILES_MAX_KEYS:
            raise CtlError(errors.PRECONDITION, STEP, "最多登记 %d 把公钥，先清除不用的" % config.FILES_MAX_KEYS)
        keys.append((kind, b64, comment, fp))
        _write(ctx, _paths(info)["keys"], _keys_text(keys, info), 0o644)
    return {"id": ws_id, "fingerprint": fp, "keys": len(keys)}


def clear_sshkey(cmd, ctx):
    """不带输入：清除全部；输入一行指纹（SHA256:…）：只清除这一把。"""
    ws_id = cmd.ws_id
    _guard(ctx, ws_id)
    info = derive_for(ctx, ws_id)
    text = ctx.read_request(256)
    only = None
    if text is not None and text.strip():
        only = text.strip()
        if not _FPR_RE.fullmatch(only):
            _bad()
    with ctx.store.id_lock(ws_id):
        before = _read_keys(ctx, info)
        # 通讯区的文件互传钥匙（xfer）不归这个命令管：它跟着 filelink add/remove 走，用户的 clear-sshkey 不该悄悄断掉它
        keep = [k for k in before if k[2] != _COMMENT or (only is not None and k[3] != only)]
        if ctx.files.read_text(_paths(info)["keys"]) is not None:
            _write(ctx, _paths(info)["keys"], _keys_text(keep, info), 0o644)
    return {"id": ws_id, "removed": len(before) - len(keep), "keys": len(keep)}


# ---------------------------------------------------------------- 通讯区的文件互传钥匙（设计 26）

def register_xfer_key(ctx, ws_id, comm_id, pub_text):
    """登记通讯区的钥匙：一个通讯区一把，再登记就换掉旧的。返回指纹。目标要在（没拆除）。"""
    rec = _guard(ctx, ws_id)
    kind, b64, _comment, fp = parse_key(pub_text)
    comment = xfer_comment(comm_id)
    with ctx.store.id_lock(ws_id):
        info, paths, _uid = _prepare(ctx, ws_id, rec)
        keys = [k for k in _read_keys(ctx, info) if k[2] != comment and k[3] != fp]
        if len(keys) >= config.FILES_MAX_KEYS:
            raise CtlError(errors.PRECONDITION, STEP, "最多登记 %d 把公钥，先清除不用的" % config.FILES_MAX_KEYS)
        keys.append((kind, b64, comment, fp))
        _write(ctx, paths["keys"], _keys_text(keys, info), 0o644)
    return fp


def remove_xfer_key(ctx, ws_id, comm_id):
    """撤销通讯区的钥匙。目标不在了、授权文件没有，都算没有可撤的（返回 0），不抛错。"""
    rec = ctx.store.get(ws_id)
    if rec is None or rec["state"] in ("destroyed", "destroying"):
        return 0
    info = derive_for(ctx, ws_id)
    comment = xfer_comment(comm_id)
    with ctx.store.id_lock(ws_id):
        if ctx.files.read_text(_paths(info)["keys"]) is None:
            return 0
        before = _read_keys(ctx, info)
        keep = [k for k in before if k[2] != comment]
        if len(keep) != len(before):
            _write(ctx, _paths(info)["keys"], _keys_text(keep, info), 0o644)
    return len(before) - len(keep)


def host_public_key(ctx, ws_id):
    """目标文件通道的主机公钥（ssh-ed25519 AAAA…），没有返回 None。通讯区把它钉住，不信任第一次连接。"""
    pub = _host_pub(ctx, _paths(derive(ws_id)))
    return pub["key"] if pub else None


def files_info(cmd, ctx):
    """给本机工具（mutagen-panel）用的一次性信息：地址、端口、主机公钥和指纹、已登记的公钥、默认目录、通道是否在线。
    如果主机密钥还没生成（这一套从没启动过），先准备好，这样本机可以直接钉住它。"""
    ws_id = cmd.ws_id
    rec = _guard(ctx, ws_id)
    with ctx.store.id_lock(ws_id):
        _prepare(ctx, ws_id, rec)
    return {"id": ws_id, "state": rec["state"], "files": snapshot(ctx, ws_id, rec)}


def files_list(cmd, ctx):
    """本机工具选工作区用：没拆除的工作区各一项（编号、状态、用户、文件通道现场）。只读，不准备任何文件。"""
    out = []
    for ws_id, rec in sorted(ctx.store.records().items()):
        if rec["state"] in ("destroyed", "destroying"):
            continue
        out.append({"id": ws_id, "state": rec["state"], "user": rec["user"], "files": snapshot(ctx, ws_id, rec)})
    return {"workspaces": out}
