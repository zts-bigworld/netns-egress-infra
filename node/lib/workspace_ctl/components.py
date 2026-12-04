"""set-component：单独开关一套里的可选组件（设计 19）。

组件有四个：
  desktop  桌面（Xvnc + Xfce），连同 xrdp、远程桌面转发、浏览器桌面（noVNC）一起开关
  rdp      远程桌面入口（xrdp + 主机上的远程桌面转发 + 浏览器桌面 noVNC）；桌面保持运行
  files    文件通道（给 Mutagen 同步用的 sshd 和 ACL 定时器）
  wxbridge 微信桥（只有通讯区有）。它是桌面里 Xfce 自启动拉起的进程，不是单元，root 又不读写通讯区的家目录，
           所以不动任何单元：在 root 专用的控制目录里放一个 off 文件（打开就删掉），目录经桌面单元只读绑进这一套
           （role.py）。微信桥入口启动时先看它，运行中的微信桥也轮询它。微信本身和登录不受影响，桌面不重启。

选择记在状态文件里，以后的启动、服务器重启都按它来（关掉的同时取消开机自启）。
这一套在运行：马上生效。已停止或失败：关只是确保那几个单元停着、不开机自启；开只记下选择，下次启动时生效。
工作区本身（网络、工作区服务、访问转发）不能在这里停，要停整套用 stop。
"""

from . import config, errors, files, rdp, role
from .errors import CtlError
from .lifecycle import _has_desktop, _novnc_unit_exists, _run, component_on, desktop_units, start_desktop, start_rdp_entry
from .state import derive, derive_for

_ALLOWED = ("running", "stopped", "failed")


def _stop(ctx, units, step):
    for unit in units:
        _run(ctx.runner, [config.BIN["systemctl"], "stop", unit], step, timeout=60, ok=(0, 5))


def _disable(ctx, units):
    if units:
        _run(ctx.runner, [config.BIN["systemctl"], "disable", *units], "停用单元", timeout=30, ok=(0, 5))


def _enable(ctx, units):
    if units:
        _run(ctx.runner, [config.BIN["systemctl"], "enable", *units], "启用单元", timeout=30)


def _desktop_off(ctx, info):
    # 由外向内，和 stop 的顺序一样：noVNC、RDP 转发、xrdp，最后桌面（桌面里的程序随单元一起结束）
    _stop(ctx, [info["novncUnit"], info["rdpUnit"]], "停止转发")
    _stop(ctx, [info["xrdpUnit"], info["desktopUnit"]], "停止服务")
    units = [info["desktopUnit"], info["xrdpUnit"], info["rdpUnit"]]
    if _novnc_unit_exists(ctx, info):
        units.append(info["novncUnit"])  # 不存在的单元 disable 会返回 1
    _disable(ctx, units)


def _rdp_off(ctx, info):
    # 远程桌面入口 = RDP（xrdp + 转发）+ 浏览器桌面（noVNC，设计 21）：由外向内，桌面本身保持运行
    _stop(ctx, [info["novncUnit"], info["rdpUnit"]], "停止转发")
    _stop(ctx, [info["xrdpUnit"]], "停止服务")
    units = [info["xrdpUnit"], info["rdpUnit"]]
    if _novnc_unit_exists(ctx, info):
        units.append(info["novncUnit"])  # 不存在的单元 disable 会返回 1
    _disable(ctx, units)


def run(cmd, ctx):
    ws_id, name, on = cmd.ws_id, cmd.component, cmd.option == "on"
    with ctx.store.id_lock(ws_id):
        rec = ctx.store.get(ws_id)
        if rec is None:
            raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
        if rec["state"] not in _ALLOWED:
            raise CtlError(errors.PRECONDITION, "状态", "这一套正在创建、启动、停止或拆除，等它做完再试")
        if name == "wxbridge" and not role.is_comm(rec):
            raise CtlError(errors.PRECONDITION, "组件", "只有通讯区有微信桥")
        if name in ("desktop", "rdp") and not _has_desktop(rec):
            raise CtlError(errors.PRECONDITION, "组件", "这一套还没有安装桌面环境")
        if name == "rdp" and on and not component_on(rec, "desktop"):
            raise CtlError(errors.PRECONDITION, "组件", "桌面关着，先打开桌面")
        # 先记下选择：后面哪一步失败，下次启动也按管理员的选择来
        rec = ctx.store.set_component(ws_id, name, on)
        info = derive_for(ctx, ws_id)
        running = rec["state"] == "running"
        applied = False
        if name == "wxbridge":
            # 文件一放就生效（微信桥看到就停、删掉就能起），不看这一套在不在运行；出错只报固定的话
            try:
                role.sync_control(ctx, ws_id, rec)
            except OSError:
                raise CtlError(errors.STEP_FAILED, "微信桥开关", "这一步失败")
            return {"id": ws_id, "component": name, "on": on, "applied": True}
        if not on:
            if name == "desktop":
                _desktop_off(ctx, info)
            elif name == "rdp":
                _rdp_off(ctx, info)
            else:
                files.stop(ctx, ws_id)
            applied = True
        elif running:
            if name == "desktop":
                rdp_entry = component_on(rec, "rdp")
                start_desktop(ctx, ws_id, rec, rdp_entry=rdp_entry)
                _enable(ctx, desktop_units(ctx, info, rdp_entry=rdp_entry))
            elif name == "rdp":
                rdp.ensure(ctx, ws_id, rec)
                start_rdp_entry(ctx, ws_id)
                _enable(ctx, desktop_units(ctx, info, rdp_entry=True, desktop=False))
            elif not files.start(ctx, ws_id, rec):
                raise CtlError(errors.STEP_FAILED, "文件通道", "文件通道没有起来")
            applied = True
    return {"id": ws_id, "component": name, "on": on, "applied": applied}
