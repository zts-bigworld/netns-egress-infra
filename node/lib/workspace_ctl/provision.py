"""provision：保证整机的桌面软件包，创建用户和单元文件，不启动。

useradd 的退出码不可信（本机 lastlog 不可改，退出码可能非 0 但用户已建好）。
以 getent 的结果为准。同名单元若不是本系统生成的，停止且不覆盖。
"""

from . import commpkgs, config, errors, hostpkgs, hoststatus, render, resources, role
from .errors import CtlError
from .runner import UnmanagedFile
from .state import derive, locked_work

_USER = "用户"
_SUDO = "无 sudo 检查"
_CONFLICT = "已有同名文件不是本系统生成的，不覆盖"


def _run(runner, argv, step, timeout=30, ok=(0,)):
    res = runner.run(argv, timeout=timeout)
    if res.returncode not in ok:
        raise CtlError(errors.STEP_FAILED, step, "这一步失败")
    return res


def _passwd(runner, user):
    res = runner.run([config.BIN["getent"], "passwd", user], timeout=15)
    if res.returncode == 2:
        return None
    if res.returncode != 0 or not res.stdout.strip():
        raise CtlError(errors.STEP_FAILED, _USER, "这一步失败")
    parts = res.stdout.splitlines()[0].split(":")
    if len(parts) < 7 or parts[0] != user:
        raise CtlError(errors.STEP_FAILED, _USER, "这一步失败")
    return parts


def is_ours(info, entry):
    """passwd 的一行（字段列表）是不是本系统给这一套建的用户。用户名就是编号的（老的、默认的）不看标记：
    以前建的没有写；自己指定的用户名必须带 config.USER_MARK，免得接管、锁住、删掉别人的同名账号。"""
    if entry is None:
        return False
    if info["user"] == info["id"]:
        return True
    return len(entry) >= 7 and entry[4] == config.USER_MARK % info["id"]


def _ensure_user(ctx, info):
    user = info["user"]
    home = info["home"]
    existing = _passwd(ctx.runner, user)
    if existing is None:
        # 退出码故意不检查。lastlog 不可改时 useradd 会失败，但用户可能已经建好。
        ctx.runner.run([
            config.BIN["useradd"], "--create-home", "--home-dir", home,
            "--user-group", "--shell", "/bin/bash", "--comment", config.USER_MARK % info["id"], user,
        ], timeout=30)
        existing = _passwd(ctx.runner, user)
    if existing is not None and not is_ours(info, existing):
        # 自己指定的用户名，系统里却已经有一个不是本系统建的同名用户（allocate 之后才有人建的）：不接管
        raise CtlError(errors.STEP_FAILED, _USER, "服务器上已经有这个用户名，不是本系统建的，不接管")
    if existing is None or existing[5] != home or existing[6] != "/bin/bash":
        raise CtlError(errors.STEP_FAILED, _USER, "这一步失败")
    if not existing[2].isdigit() or int(existing[2]) == 0:
        raise CtlError(errors.STEP_FAILED, _USER, "这一步失败")
    group = _run(ctx.runner, [config.BIN["getent"], "group", user], _USER, timeout=15)
    group_name = group.stdout.splitlines()[0].split(":", 1)[0] if group.stdout.strip() else ""
    if group_name != user:
        raise CtlError(errors.STEP_FAILED, _USER, "这一步失败")
    _run(ctx.runner, [config.BIN["passwd"], "-l", user], _USER, timeout=15)
    if ctx.files.dir_owner(home) != int(existing[2]):
        raise CtlError(errors.STEP_FAILED, _USER, "这一步失败")
    try:
        # 只改权限，不改属主：家目录属于 wsNN，改成 root 它就写不了自己的家目录。
        ctx.files.chmod_dir_nofollow(home, 0o750, chown_root=False)
    except OSError:
        raise CtlError(errors.STEP_FAILED, _USER, "这一步失败")


def _ensure_no_sudo(ctx, user):
    listed = _run(ctx.runner, [config.BIN["id"], "-nG", user], _SUDO, timeout=15)
    groups = listed.stdout.split()
    if "sudo" in groups or "admin" in groups:
        raise CtlError(errors.STEP_FAILED, _SUDO, "无 sudo 检查未通过")
    # 不能 sudo 时这条命令的退出码通常不是 0，只认输出里的固定句子。
    sudo = ctx.runner.run([config.BIN["sudo"], "-l", "-U", user], timeout=15)
    if "not allowed" not in sudo.stdout.lower():
        raise CtlError(errors.STEP_FAILED, _SUDO, "无 sudo 检查未通过")


def _write_files(ctx, info, port, rec):
    try:
        ctx.files.ensure_dir(info["scriptDir"], 0o750)
    except OSError:
        raise CtlError(errors.STEP_FAILED, "生成脚本", "这一步失败")
    rendered = render.render_all(
        ctx.template_dir, info["id"], port, resources.cpus_of(rec), resources.memory_of(rec), user=info["user"],
    )
    for dest, text, mode in rendered:
        step = "生成脚本" if dest.endswith(".sh") else "生成单元"
        try:
            ctx.files.write_managed(dest, text, mode)
        except UnmanagedFile:
            raise CtlError(errors.STEP_FAILED, "单元文件冲突", _CONFLICT)
        except OSError:
            raise CtlError(errors.STEP_FAILED, step, "这一步失败")


def run(cmd, ctx):
    ws_id = cmd.ws_id
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    # 已经在运行就什么都不做。继续往下会把状态改成 stopped。
    if rec["state"] == "running":
        return {"id": ws_id, "state": "running"}
    if rec["state"] not in ("allocating", "stopped", "failed"):
        raise CtlError(errors.PRECONDITION, "状态", "当前状态不能创建")
    if not hoststatus.check_os(ctx.files)[0] or not hoststatus.check_firewall(ctx.runner)[0]:
        raise CtlError(errors.PRECONDITION, "整机准备", "防火墙或系统检查未通过")
    with locked_work(ctx.store, ws_id, "provisioning"):
        rec = ctx.store.get(ws_id)
        info = derive(ws_id, rec["user"])
        # 整机共享的桌面软件和 Chrome 的下载缓存：第一次创建时装，之后一眼核对完就过。
        hostpkgs.ensure(ctx)
        # 通讯区（设计 24）：微信和 OCR 的离线缓存，第一次创建通讯区时下载，之后核对完就过
        comm = role.is_comm(rec)
        if comm:
            commpkgs.ensure(ctx)
        _ensure_user(ctx, info)
        _ensure_no_sudo(ctx, info["user"])
        _write_files(ctx, info, rec["port"], rec)
        if comm:
            try:
                role.write(ctx, info)
            except UnmanagedFile:
                raise CtlError(errors.STEP_FAILED, "单元文件冲突", _CONFLICT)
            except OSError:
                raise CtlError(errors.STEP_FAILED, "生成单元", "这一步失败")
            # 桌面单元的 drop-in 要绑这一套的控制目录（微信桥的开关），目录得先在
            try:
                role.sync_control(ctx, ws_id, rec)
            except OSError:
                raise CtlError(errors.STEP_FAILED, "微信桥开关", "这一步失败")
        _run(ctx.runner, [config.BIN["systemctl"], "daemon-reload"], "重载 systemd", timeout=60)
        ctx.store.set_state(ws_id, "stopped")
    return {"id": ws_id, "state": "stopped"}
