"""wxbridge-mode：微信桥的人工模式 / 自动模式（管理页面详情里的开关）。

人工模式 = 微信桥只看不动（自己家目录里的 ~/.wxbridge/pause 存在）。root 不往通讯区的家目录里写东西，
所以和微信号名单一样走控制目录：写 mode.json {"mode": "manual"|"auto", "seq": 毫秒数}，目录只读绑进通讯区。
微信桥每一轮看一眼，seq 比它上次处理的新，就建或删 pause 文件。之后桌面图标、/暂停、/继续照旧能拨，谁后动听谁的；
页面上看到的状态仍然是微信桥自己写的 status.json（paused 就是人工模式），不是这里写的请求。
只写一个小文件，不看这一套在不在运行；通讯区没在跑时，下次微信桥起来就会读到。
"""
import json

from . import errors, role
from .errors import CtlError

STEP = "微信桥模式"


def set_mode(cmd, ctx):
    ws_id = cmd.ws_id
    mode = cmd.option
    rec = ctx.store.get(ws_id)
    if rec is None or rec.get("state") == "destroyed":
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if not role.is_comm(rec):
        raise CtlError(errors.PRECONDITION, STEP, "只有通讯区有微信桥")
    text = json.dumps({"mode": mode, "seq": int(ctx.clock() * 1000)}) + "\n"
    try:
        ctx.files.ensure_dir(role.control_dir(ws_id), 0o755)
        ctx.files.write_plain(role.mode_file(ws_id), text, 0o644)
    except OSError:
        raise CtlError(errors.STEP_FAILED, STEP, "没能写给微信桥")
    return {"id": ws_id, "mode": mode}
