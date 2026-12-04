"""两种类型（设计 24 第零节）：工作区（work，原来的）和通讯区（comm）。

通讯区和工作区用同一套模板渲染单元，**模板一行不改**；通讯区多出来的只是几个 systemd drop-in
（<单元>.d/50-workspace-comm.conf）：
- slice：CPUWeight=20，忙的时候让着工作区；
- 工作区服务、桌面、安装单元：OOMScoreAdjust=800，整机内存真不够时内核先杀通讯区的进程；
- 桌面、安装单元：Environment=WS_ROLE=comm，ws-setup.sh 据此装微信和 OCR、不装智能体和 Chrome。
- 桌面单元：BindReadOnlyPaths 把 root 专用目录里属于这一套的控制目录绑成桌面私有 /tmp 里的 config.WXBRIDGE_CTL_MOUNT
  （组件开关里的「微信桥」，见 config.WXBRIDGE_CTL_DIR）。只绑这一套自己的；挂载点也在这一套私有的 /tmp 里，
  别的套（包括智能体所在的工作区）连这个名字都看不到。4.6.0-comm 把挂载点放在 /run 下，systemd 会在各套共用的主机 /run
  上建一个空目录，名字漏给了所有套（D1-5）；start 会按新位置重写 drop-in，并在没有通讯区桌面运行时删掉那个空目录。
这样已有的工作区（ws01）渲染出来的单元和以前完全一样。drop-in 带本系统标记，拆除时一并删掉。
"""

import json

from . import config, features
from .runner import UnmanagedFile


def role_of(rec):
    """老记录没有 role，就是工作区。"""
    value = (rec or {}).get("role")
    return value if value in config.ROLES else config.ROLE_WORK


def is_comm(rec):
    return role_of(rec) == config.ROLE_COMM


def _head(what):
    return "%s\n# 通讯区（共享型，设计 24）：%s。由 workspace-ctl 生成，拆除时删除。\n" % (config.MANAGED_MARKER, what)


def control_dir(ws_id):
    """这一套的控制目录（root 专用，经桌面单元绑进这一套）。"""
    return config.WXBRIDGE_CTL_DIR + "/" + ws_id


def contacts_file(ws_id):
    return control_dir(ws_id) + "/" + config.CONTACTS_FILE


def mode_file(ws_id):
    return control_dir(ws_id) + "/" + config.WXBRIDGE_MODE_FILE


def target_home_file(ws_id):
    return control_dir(ws_id) + "/" + config.WXBRIDGE_TARGET_HOME_FILE


def control_flag(ws_id):
    return control_dir(ws_id) + "/" + config.WXBRIDGE_OFF_FILE


def dropins(info):
    """返回 [(目录, 文件路径, 正文)]。"""
    oom = "OOMScoreAdjust=%d\n" % config.COMM_OOM_SCORE_ADJ
    role_env = "Environment=WS_ROLE=%s\n" % config.ROLE_COMM
    # 只读绑定：这一套里的进程只能看，不能改（关不关微信桥由管理员在页面上定，微信桥自己改不了）。
    # 不加 "-"：目录必须在（sync_control 在创建和每次启动前都会建），不在就让桌面起不来，不要悄悄起一个关不掉的微信桥。
    bind = "BindReadOnlyPaths=%s:%s\n" % (control_dir(info["id"]), config.WXBRIDGE_CTL_MOUNT)
    plan = (
        (info["slice"], _head("忙的时候让着工作区") + "[Slice]\nCPUWeight=%d\n" % config.COMM_CPU_WEIGHT),
        (info["units"][1], _head("整机内存不够时先回收") + "[Service]\n" + oom),
        (info["desktopUnit"], _head("整机内存不够时先回收；桌面里装的是微信；微信桥的开关目录") + "[Service]\n" + oom + role_env + bind),
        (info["setupUnit"], _head("安装微信和 OCR，不装智能体和 Chrome") + "[Service]\n" + oom + role_env),
    )
    out = []
    for unit, text in plan:
        directory = "%s/%s.d" % (config.SYSTEMD_DIR, unit)
        out.append((directory, directory + "/" + config.COMM_DROPIN, text))
    return out


def write(ctx, info):
    """写 drop-in。同名文件不是本系统生成的就抛 UnmanagedFile（调用方按单元文件冲突处理）。
    返回有没有文件变了：变了调用方要 daemon-reload（升级后第一次启动旧通讯区时会变）。"""
    changed = False
    for directory, path, text in dropins(info):
        if ctx.files.read_text(path) == text:
            continue
        ctx.files.ensure_dir(directory, 0o755)
        ctx.files.write_managed(path, text, 0o644)
        changed = True
    return changed


def remove_legacy_mount(ctx):
    """删掉 4.6.0-comm 在主机 /run 上留下的空挂载点目录（D1-5）。只删空的真目录：符号链接、非空、正被挂载都会失败，失败就留着。
    调用方要保证这时没有通讯区桌面在运行：别的挂载命名空间里还挂在它上面时，删掉会把那边的绑定一起摘掉。"""
    path = config.WXBRIDGE_LEGACY_MOUNT
    if not ctx.files.is_dir_nofollow(path):
        return False
    try:
        ctx.files.remove_dir(path)
    except OSError:
        return False
    return True


def sync_control(ctx, ws_id, rec):
    """让控制目录和记录一致：目录在（桌面单元启动时要绑它），记录里微信桥是关的就放 off 文件，开的就删掉。
    创建通讯区、每次启动、每次拨开关都调：文件被人删了、写到一半失败了，下次启动按记录补上。出错抛 OSError。"""
    if not is_comm(rec):
        return
    ctx.files.ensure_dir(config.WXBRIDGE_CTL_DIR, 0o700)
    ctx.files.ensure_dir(control_dir(ws_id), 0o755)
    flag = control_flag(ws_id)
    if (rec.get("components") or {}).get("wxbridge", True):
        ctx.files.remove_plain(flag)
    else:
        ctx.files.write_plain(flag, "", 0o644)
    # 目标工作区的家目录（用户名可以自己指定以后，不一定是 /home/<编号>）：微信桥默认在这里开终端
    target = ctx.store.get(rec["target"]) if rec.get("target") else None
    if target is not None:
        ctx.files.write_plain(target_home_file(ws_id), target["home"] + "\n", 0o644)
    text = contacts_text(rec, features.read(ctx.files))
    if text is not None:
        ctx.files.write_plain(contacts_file(ws_id), text, 0o644)


def contacts_text(rec, feats):
    """控制目录里给微信桥的 contacts.json 的全文；没有名单（不该发生）是 None。

    微信号名单（设计 24 D5）：管理页面上改的，微信桥只读这一份（它自己的 config.json 里的 contact 只是老办法）。
    微信群（设计 27 D6-2）只在有的时候写：没有群的通讯区，文件和以前一字不差（微信桥按文件内容判断名单改没改）。
    装机时选的功能（设计 28）：没开私聊，微信号给空的并写 "private": false（微信桥就不会退回老办法认「主控」）；
    没开群聊，群不给并写 "group": false。记录里的名单不动，以后重装时再勾上，原来配的号和群还在。都开着时这两项不写，
    文件和以前一样。"""
    contacts = rec.get("contacts") or ([{"name": rec["contact"], "agent": "claude"}] if rec.get("contact") else [])
    if not contacts:
        return None
    data = {"contacts": contacts if feats["private"] else []}
    if feats["group"] and rec.get("groups"):
        data["groups"] = rec["groups"]
    if not feats["private"]:
        data["private"] = False
    if not feats["group"]:
        data["group"] = False
    return json.dumps(data, ensure_ascii=False) + "\n"


def refresh_contacts(ctx, ws_id, rec):
    """fw-compat 每 30 秒调一次：重装时改了功能（设计 28），运行中的通讯区不用重启，半分钟内微信桥就按新的名单重新拉起。
    只在控制目录已经在的时候写（没创建完、拆了的不管），内容一样不写。返回写了没有。出错抛 OSError。"""
    if not is_comm(rec) or not ctx.files.is_dir_nofollow(control_dir(ws_id)):
        return False
    text = contacts_text(rec, features.read(ctx.files))
    if text is None or ctx.files.read_text(contacts_file(ws_id)) == text:
        return False
    ctx.files.write_plain(contacts_file(ws_id), text, 0o644)
    return True


def remove(ctx, info):
    """删 drop-in（没有就算了）；目录空了顺手删掉，不空（别人放了东西）就留着。控制目录和里面的开关文件一并删，父目录留着。"""
    for directory, path, _text in dropins(info):
        ctx.files.remove_managed(path)
        if ctx.files.is_dir_nofollow(directory):
            try:
                ctx.files.remove_dir(directory)
            except OSError:
                pass
    ctx.files.remove_plain(control_flag(info["id"]))
    ctx.files.remove_plain(contacts_file(info["id"]))
    ctx.files.remove_plain(mode_file(info["id"]))
    ctx.files.remove_plain(target_home_file(info["id"]))
    try:
        ctx.files.remove_dir(control_dir(info["id"]))
    except OSError:
        pass


__all__ = ["role_of", "is_comm", "control_dir", "control_flag", "mode_file", "dropins", "write", "remove_legacy_mount", "sync_control", "remove",
           "contacts_text", "refresh_contacts",
           "UnmanagedFile"]
