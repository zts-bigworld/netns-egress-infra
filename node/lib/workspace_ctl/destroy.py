"""destroy：停掉这一套并删掉它的网络和单元。

2026-11-20 起不留东西（residue.py）：名字属于这一套的、本系统生成的单元（含老版本的、enable 留下的链接）全部删；
删用户前杀掉它还在的进程，删用户后清掉它在主机上可能留下的东西；最后核对一遍，还在的写进返回值的 leftovers。

--keep-home 保留用户和家目录，记录留在 state=destroyed、homeKept=true，编号不再分配。
--delete-home 删除用户和记录。userdel 的退出码不可信，以 getent 为准。
已经 destroyed 且 homeKept 的记录，再 --delete-home 只做删除用户这一步。
"""

from . import compat, compute, config, egress, errors, files, filelink, identity, inventory, orcalink, rdp, residue, role
from .errors import CtlError
from .lifecycle import _run
from .provision import _passwd, is_ours
from .runner import UnmanagedFile
from .state import _mark_failed, derive, locked_work, derive_for


def _delete_nat(ctx, info):
    iptables = config.BIN["iptables"]
    check = [
        iptables, "-t", "nat", "-C", "POSTROUTING",
        "-s", info["cidr"], "!", "-o", info["hostVeth"], "-j", "MASQUERADE",
    ]
    res = ctx.runner.run(check, timeout=15)
    if res.returncode == 1:
        return
    if res.returncode != 0:
        raise CtlError(errors.STEP_FAILED, "删除网络", "这一步失败")
    delete = list(check)
    delete[3] = "-D"
    _run(ctx.runner, delete, "删除网络", timeout=15)


def _delete_link_and_netns(ctx, info):
    ip = config.BIN["ip"]
    shown = ctx.runner.run([ip, "link", "show", info["hostVeth"]], timeout=15)
    if shown.returncode == 0:
        _run(ctx.runner, [ip, "link", "del", info["hostVeth"]], "删除网络", timeout=15)
    elif shown.returncode != 1:
        raise CtlError(errors.STEP_FAILED, "删除网络", "这一步失败")
    listed = _run(ctx.runner, [ip, "netns", "list"], "删除网络", timeout=15)
    if info["netns"] in inventory.parse_netns_list(listed.stdout):
        _run(ctx.runner, [ip, "netns", "del", info["netns"]], "删除网络", timeout=15)


def _delete_units(ctx, info):
    # 有 [Install] 的单元要 disable；slice 和一次性安装单元只需要删文件。
    units = list(info["units"]) + [
        info["desktopUnit"], info["xrdpUnit"], info["rdpUnit"], info["novncUnit"], info["egressUnit"], info["filesUnit"], info["aclTimer"],
    ]
    files_only = [info["setupUnit"], info["slice"], info["aclUnit"]]
    # 只对单元文件还在、并且是本系统生成的单元执行 disable：
    # - systemctl disable 对不存在的单元返回 1（不是 stop 的 5），创建中途失败的记录没有单元文件，
    #   不先过滤的话永远拆不掉；
    # - 不是本系统生成的同名文件，连 disable 也不碰，先停下。
    present = []
    for name in units:
        path = config.SYSTEMD_DIR + "/" + name
        if ctx.files.is_regular_file(path):
            if not ctx.files.is_managed(path):
                raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
            present.append(name)
    if present:
        _run(ctx.runner, [config.BIN["systemctl"], "disable", *present], "停用单元", timeout=30, ok=(0, 5))
    for name in files_only:
        path = config.SYSTEMD_DIR + "/" + name
        if ctx.files.is_regular_file(path) and not ctx.files.is_managed(path):
            raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    # 通讯区的 drop-in（设计 24）：工作区没有，删的时候什么也不做
    try:
        role.remove(ctx, info)
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        raise CtlError(errors.STEP_FAILED, "删除单元文件", "这一步失败")
    for name in units + files_only:
        path = config.SYSTEMD_DIR + "/" + name
        try:
            ctx.files.remove_managed(path)
        except UnmanagedFile:
            raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
        except OSError:
            raise CtlError(errors.STEP_FAILED, "删除单元文件", "这一步失败")
    # 代理出口的配置文件（含账号口令）：拆除时一并删掉。单元文件在上面的 units 里已经删了。
    try:
        ctx.files.remove_managed(info["egressConf"])
        ctx.files.remove_managed(info["egressRules"])
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        raise CtlError(errors.STEP_FAILED, "删除单元文件", "这一步失败")
    # 环境特征（machine-id 等）：拆除时一并删掉
    try:
        identity.remove_files(ctx, info)
    except OSError:
        raise CtlError(errors.STEP_FAILED, "删除单元文件", "这一步失败")
    # 文件通道的配置、主机密钥、授权公钥：拆除时一并删掉（单元文件在上面的 units 里已经删了）
    try:
        files.remove_files(ctx, info)
    except OSError:
        raise CtlError(errors.STEP_FAILED, "删除单元文件", "这一步失败")
    # 文件通道的专用用户 wsNNf 和它的家目录（只有 Mutagen 的代理程序）：保留家目录（--keep-home）时也删，那是 wsNN 的家目录
    _delete_account(ctx, info["filesUser"], lambda: files.remove_user(ctx, info))
    # 远程桌面的证书、私钥、xrdp 配置：拆除时一并删掉
    try:
        rdp.remove_files(ctx, info)
    except UnmanagedFile:
        raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
    except OSError:
        raise CtlError(errors.STEP_FAILED, "删除单元文件", "这一步失败")
    script_dir = info["scriptDir"]
    if ctx.files.is_dir_nofollow(script_dir):
        for name in ("net-up.sh", "net-down.sh"):
            try:
                ctx.files.remove_managed(script_dir + "/" + name)
            except UnmanagedFile:
                raise CtlError(errors.STEP_FAILED, "单元文件冲突", "已有同名文件不是本系统生成的，不覆盖")
            except OSError:
                raise CtlError(errors.STEP_FAILED, "删除单元文件", "这一步失败")
        try:
            ctx.files.remove_dir(script_dir)
        except OSError:
            raise CtlError(errors.STEP_FAILED, "删除单元文件", "这一步失败")
    # 名字属于这一套、上面没点到名的（老版本的单元、没开通道时的 orcalink/orcapair/xferkey、enable 留下的链接）
    left = residue.sweep_units(ctx, info["id"])
    _run(ctx.runner, [config.BIN["systemctl"], "daemon-reload"], "重载 systemd", timeout=60)
    return left


def _uid_of(ctx, user):
    """从 /etc/passwd 读 uid（不多调一次 getent：删用户的判断以 getent 为准，那几次调用的顺序不变）。没有就是 None。"""
    for line in (ctx.files.read_text(config.PASSWD_FILE) or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[0] == user:
            try:
                return int(parts[2])
            except ValueError:
                return None
    return None


def _delete_account(ctx, user, delete):
    """删一个用户：先杀掉它还在的进程，删完再清它在主机上可能留下的东西。返回清不掉的。"""
    uid = _uid_of(ctx, user)
    if uid is not None:
        residue.kill_user(uid)
    delete()
    if uid is None:
        return []
    return residue.clean_account(user, uid)


def _user_gone(ctx, info):
    res = ctx.runner.run([config.BIN["getent"], "passwd", info["user"]], timeout=15)
    if res.returncode == 0:
        return False
    if res.returncode != 2:
        return False
    return not ctx.files.is_dir_nofollow(info["home"])


def _delete_user(ctx, info):
    # 自己指定的用户名：删之前核对它是本系统给这一套建的（passwd 注释里的标记），不是就不删、停下
    if info["user"] != info["id"]:
        entry = _passwd(ctx.runner, info["user"])
        if entry is not None and not is_ours(info, entry):
            raise CtlError(errors.STEP_FAILED, "删除用户", "这个用户不是本系统建的，不删")
    # 退出码不可信。lastlog 不可改时 userdel 可能非 0，但用户已经删掉。
    ctx.runner.run([config.BIN["userdel"], "-r", info["user"]], timeout=30)
    if not _user_gone(ctx, info):
        raise CtlError(errors.STEP_FAILED, "删除用户", "这一步失败")


def _stop_units(ctx, info):
    _net, svc, proxy = info["units"]
    # 没有桌面的套（老的）这几个单元不存在，stop 返回 5，算通过。
    # 文件通道是附加功能：停不掉不挡拆除（命名空间删掉后它也起不来）
    for unit in (info["filesUnit"], info["aclTimer"], info["aclUnit"]):
        ctx.runner.run([config.BIN["systemctl"], "stop", unit], timeout=60)
    _run(ctx.runner, [config.BIN["systemctl"], "stop", info["novncUnit"]], "停止转发", timeout=60, ok=(0, 5))
    _run(ctx.runner, [config.BIN["systemctl"], "stop", info["rdpUnit"]], "停止转发", timeout=60, ok=(0, 5))
    _run(ctx.runner, [config.BIN["systemctl"], "stop", info["xrdpUnit"]], "停止服务", timeout=60, ok=(0, 5))
    _run(ctx.runner, [config.BIN["systemctl"], "stop", info["desktopUnit"]], "停止服务", timeout=60, ok=(0, 5))
    _run(ctx.runner, [config.BIN["systemctl"], "stop", info["setupUnit"]], "停止服务", timeout=60, ok=(0, 5))
    _run(ctx.runner, [config.BIN["systemctl"], "stop", proxy], "停止转发", timeout=60, ok=(0, 5))
    _run(ctx.runner, [config.BIN["systemctl"], "stop", svc], "停止服务", timeout=60, ok=(0, 5))
    # 代理出口的转发程序：工作区的进程都停了之后、网络之前。没配代理的套这个单元不存在，stop 返回 5，算通过。
    _run(ctx.runner, [config.BIN["systemctl"], "stop", info["egressUnit"]], "停止转发", timeout=60, ok=(0, 5))
    _run(ctx.runner, [config.BIN["systemctl"], "stop", _net], "停止网络", timeout=60, ok=(0, 5))


def _finish_delete_home(ctx, ws_id, info):
    left = _delete_account(ctx, info["user"], lambda: _delete_user(ctx, info))
    ctx.store.delete(ws_id)
    return left


def _forget_compat_if_unused(ctx):
    """最后一套也拆除了：把为共存加在别的防火墙表里的两条放行规则删掉（只删带我们注释的）。还有别的套就留着。"""
    if all(rec["state"] == "destroyed" for rec in ctx.store.records().values()):
        compat.remove(ctx)


def run(cmd, ctx):
    ws_id = cmd.ws_id
    delete_home = cmd.option == "--delete-home"
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if rec["state"] == "destroyed" and rec["homeKept"] and not delete_home:
        return {"id": ws_id, "state": "destroyed", "homeKept": True}
    info = derive_for(ctx, ws_id)
    if rec["state"] == "destroyed" and rec["homeKept"] and delete_home:
        with ctx.store.id_lock(ws_id):
            ctx.store.set_state(ws_id, "destroying")
            try:
                left = _finish_delete_home(ctx, ws_id, info)
            except CtlError as exc:
                _mark_failed(ctx.store, ws_id, exc.step)
                raise
            except Exception:
                _mark_failed(ctx.store, ws_id, "内部错误")
                raise CtlError(errors.STEP_FAILED, "内部错误", "程序内部错误")
        left += residue.leftovers(ctx, info, account_deleted=True)
        return {"id": ws_id, "state": "destroyed", "homeKept": False, "deleted": True, "leftovers": left}
    if rec["state"] not in (
        "allocating", "provisioning", "stopped", "starting", "running",
        "stopping", "failed", "destroying", "destroyed",
    ):
        raise CtlError(errors.PRECONDITION, "状态", "当前状态不能拆除")
    with locked_work(ctx.store, ws_id, "destroying"):
        # Orca 通道（设计 25）：拆除通讯区或它的目标之前，先撤通道（规则、转发单元），通道不留到命名空间没了以后
        if filelink.involved(ctx, ws_id):
            filelink.retire(ctx, ws_id)
        # 本地算力站（设计 29）：钥匙、策略、状态目录、专用账号 wsNNc，先于命名空间一起删
        if compute.involved(ctx, ws_id):
            compute.retire(ctx, ws_id)
        if orcalink.involved(ctx, ws_id):
            orcalink.retire(ctx, ws_id)
        _stop_units(ctx, info)
        _delete_nat(ctx, info)
        _delete_link_and_netns(ctx, info)
        left = _delete_units(ctx, info)
        if delete_home:
            left += _finish_delete_home(ctx, ws_id, info)
        else:
            ctx.store.set_egress(ws_id)  # 配置文件已经删了，记录里的摘要也清掉
            ctx.store.set_identity(ws_id)
            ctx.store.set_state(ws_id, "destroyed", home_kept=True)
    _forget_compat_if_unused(ctx)
    left += residue.leftovers(ctx, info, account_deleted=delete_home)
    if delete_home:
        return {"id": ws_id, "state": "destroyed", "homeKept": False, "deleted": True, "leftovers": left}
    return {"id": ws_id, "state": "destroyed", "homeKept": True, "leftovers": left}
