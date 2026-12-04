"""set-resources：改一套已经创建的工作区的 CPU 核数和内存。

只能在停止或失败时做（运行中的服务单元里写着旧的限制，要停了再启动才生效，所以不在运行中改）。
请求（cpus、memoryMB 都要给）从标准输入来，范围检查和创建时一样（resources.validate）：
核数不超过整机，内存在最小值和整机可分配量之间。启动时还会再检查一次「运行中各套的内存之和不超过整机可分配」。

做法：把已经存在的单元文件按新数值重新渲染写回去，daemon-reload，最后才记进 state.json；
中途失败就把单元文件原样写回，记录不动。文件通道和代理出口的单元不在 render_all 里，已经存在的也一起改，
这样「改完资源」和「下次启动时它们自己再写一遍」得到同一份内容。
"""

import os

from . import config, egress, errors, render, resources
from .errors import CtlError
from .runner import UnmanagedFile
from .state import derive

STEP = "修改资源"
_ALLOWED_STATES = ("stopped", "failed")
_CONFLICT = "已有同名文件不是本系统生成的，不覆盖"


def _guard(ctx, ws_id):
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if rec["state"] not in _ALLOWED_STATES:
        raise CtlError(errors.PRECONDITION, "状态", "运行中要先停止，再改资源")
    return rec


def _wanted(ctx, ws_id, rec, cpus, memory_mb):
    """(目标路径, 新正文, 权限)：只含磁盘上已经存在的单元文件，不凭空创建。"""
    info = derive(ws_id, rec["user"])
    items = []
    for dest, text, mode in render.render_all(ctx.template_dir, ws_id, rec["port"], cpus, memory_mb, user=rec["user"]):
        if os.path.dirname(dest) == config.SYSTEMD_DIR:
            items.append((dest, text, mode))
    dest = os.path.join(config.SYSTEMD_DIR, info["filesUnit"])
    items.append((dest, render.render_template(ctx.template_dir, "wsNN-files.service", ws_id, rec["port"], cpus, memory_mb, user=rec["user"]), 0o644))
    # 转发程序的单元和这一套的资源无关（自己的上限是写死的），由 egress.unit_text 生成（带转发程序的摘要），这里照它写
    items.append((os.path.join(config.SYSTEMD_DIR, info["egressUnit"]), egress.unit_text(ctx, ws_id, rec), 0o644))
    # 磁盘上有、并且按新数值渲染出来和现在不一样的才写（有的单元的限制是写死的，和这一套的资源无关，不用动）
    return [(dest, text, mode) for dest, text, mode in items
            if ctx.files.read_text(dest) is not None and ctx.files.read_text(dest) != text]


def _restore(ctx, before):
    for dest, old, mode in before:
        try:
            ctx.files.write_managed(dest, old, mode)
        except (OSError, UnmanagedFile):
            pass


def set_resources(cmd, ctx):
    ws_id = cmd.ws_id
    rec = _guard(ctx, ws_id)
    cpus, memory_mb = resources.parse_set_request(ctx.read_request(resources.MAX_REQUEST_BYTES))
    resources.validate(cpus, memory_mb, ctx.files)
    if rec["state"] == "stopped" and (cpus, memory_mb) == (resources.cpus_of(rec), resources.memory_of(rec)):
        raise CtlError(errors.PRECONDITION, STEP, "资源没有变化")

    with ctx.store.id_lock(ws_id):
        items = _wanted(ctx, ws_id, rec, cpus, memory_mb)
        before = [(dest, ctx.files.read_text(dest), mode) for dest, _text, mode in items]
        try:
            for dest, text, mode in items:
                ctx.files.write_managed(dest, text, mode)
            res = ctx.runner.run([config.BIN["systemctl"], "daemon-reload"], timeout=60)
            if res.returncode != 0:
                raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")
            ctx.store.set_resources(ws_id, cpus, memory_mb)
        except UnmanagedFile:
            _restore(ctx, before)
            raise CtlError(errors.STEP_FAILED, "单元文件冲突", _CONFLICT)
        except (OSError, CtlError) as exc:
            _restore(ctx, before)
            if isinstance(exc, CtlError):
                raise
            raise CtlError(errors.STEP_FAILED, STEP, "这一步失败")
    return {"id": ws_id, "cpus": cpus, "memoryMB": memory_mb}
