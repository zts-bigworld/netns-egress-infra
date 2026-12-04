"""set-port：整套更换端口。

失败时不把记录里的端口改回旧值。旧端口只留在这一次调用的内存里，用来核对它已经不被占用。
不新增状态名：运行中的套先进入 starting，其余进入 stopping。
"""

import os

from . import alloc, config, errors, hoststatus, orcalink, render, resources
from .errors import CtlError
from .lifecycle import _listeners, start_service_and_proxy
from .runner import UnmanagedFile
from .state import derive, locked_work, derive_for

_ALLOWED = ("running", "stopped", "failed")
_CONFLICT = "已有同名文件不是本系统生成的，不覆盖"


def _fail(step):
    raise CtlError(errors.STEP_FAILED, step, "这一步失败")


def _run(runner, argv, step, timeout=30, ok=(0,)):
    res = runner.run(argv, timeout=timeout)
    if res.returncode not in ok:
        _fail(step)
    return res


def _reject_port(ctx, ws_id, port):
    """动手之前检查。不通过就退出，不改记录。"""
    reserved = hoststatus.read_reserved_ports(ctx.files)
    if reserved is None:
        raise CtlError(errors.PRECONDITION, "整机准备", "保留端口配置无效")
    if port in reserved:
        raise CtlError(errors.PRECONDITION, "端口", "端口已被保留")
    for other_id, rec in ctx.store.records().items():
        if other_id != ws_id and rec["port"] == port:
            raise CtlError(errors.PRECONDITION, "端口", "端口已被占用")
    inv = alloc.inspect(ctx.runner, ctx.files)
    if port in inv["ports"]:
        raise CtlError(errors.PRECONDITION, "端口", "端口已被占用")


def _rewrite_units(ctx, ws_id, port):
    info = derive_for(ctx, ws_id)
    wanted = {
        os.path.join(config.SYSTEMD_DIR, info["units"][1]),
        os.path.join(config.SYSTEMD_DIR, info["units"][2]),
    }
    wrote = 0
    # 换端口不能顺手把这一套的资源改回默认值：沿用记录里的核数和内存
    rec = ctx.store.get(ws_id) or {}
    rendered = render.render_all(
        ctx.template_dir, ws_id, port, resources.cpus_of(rec), resources.memory_of(rec), user=rec.get("user"),
    )
    for dest, text, mode in rendered:
        if dest not in wanted:
            continue
        try:
            ctx.files.write_managed(dest, text, mode)
        except UnmanagedFile:
            raise CtlError(errors.STEP_FAILED, "单元文件冲突", _CONFLICT)
        except OSError:
            raise CtlError(errors.STEP_FAILED, "生成单元", "这一步失败")
        wrote += 1
    if wrote != 2:
        raise CtlError(errors.STEP_FAILED, "生成单元", "这一步失败")


def _confirm(ctx, old_port, new_port, started):
    if started:
        if old_port != new_port and _listeners(ctx, old_port, "端口"):
            _fail("端口")
        return
    if _listeners(ctx, new_port, "端口"):
        _fail("端口")
    if old_port != new_port and _listeners(ctx, old_port, "端口"):
        _fail("端口")


def run(cmd, ctx):
    ws_id = cmd.ws_id
    port = cmd.port
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if rec["state"] not in _ALLOWED:
        raise CtlError(errors.PRECONDITION, "状态", "当前状态不能更换端口")
    if not (config.PORT_MIN <= port <= config.PORT_MAX):
        raise CtlError(errors.PRECONDITION, "端口", "端口不在这台服务器的端口组里")
    if rec["state"] != "failed" and rec["port"] == port:
        raise CtlError(errors.PRECONDITION, "端口", "端口没有变化")
    _reject_port(ctx, ws_id, port)
    old_port = rec["port"]
    was_running = rec["state"] == "running"
    begin = "starting" if was_running else "stopping"
    info = derive_for(ctx, ws_id)
    proxy_unit = info["units"][2]
    svc_unit = info["units"][1]
    with locked_work(ctx.store, ws_id, begin):
        ctx.store.set_state(ws_id, begin, port=port)
        _run(ctx.runner, [config.BIN["systemctl"], "stop", proxy_unit], "停止转发", timeout=60, ok=(0, 5))
        _run(ctx.runner, [config.BIN["systemctl"], "stop", svc_unit], "停止服务", timeout=60, ok=(0, 5))
        _rewrite_units(ctx, ws_id, port)
        _run(ctx.runner, [config.BIN["systemctl"], "daemon-reload"], "重载 systemd", timeout=60)
        if was_running:
            start_service_and_proxy(ctx, ws_id, port)
        _confirm(ctx, old_port, port, started=was_running)
        final = "running" if was_running else "stopped"
        ctx.store.set_state(ws_id, final)
        # Orca 通道（设计 25）：它是某个通道的目标时，转发单元和规则里写着端口，配对链接里的地址也变了，要跟着改、重新配对
        if orcalink.involved(ctx, ws_id):
            orcalink.target_port_changed(ctx, ws_id)
    return {"id": ws_id, "state": final, "port": port}
