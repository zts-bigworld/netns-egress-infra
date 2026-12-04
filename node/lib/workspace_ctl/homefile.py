"""以 root 读某一套家目录里的一个小文件：远程桌面口令（rdp-password）、微信桥的状态（设计 24 第 3.5 节）。

家目录是那一套自己的，它能把路径上的任何一级换成符号链接、FIFO、超大文件，所以：
- 从家目录的上一级（/home）开始，每一级都用 O_NOFOLLOW 打开，不跟随任何符号链接；
- 最后的文件必须是普通文件、属主和家目录一样、不超过 max_bytes；只读这么多；
- 读不到、不是预期的样子，一律给固定的原因词，不把路径和内容放进错误。
调用方再按各自的格式校验内容（口令必须正好 8 位字母数字；状态只取固定字段）。

这和安装面板经 SSH 以 root 读口令的脚本（install-panel/server/scripts.ts 的 rdp）是同一套规则。
"""

import json
import os
import re
import stat

from . import config, errors
from .errors import CtlError

ID_RE = re.compile(r"ws0[1-8]\Z")


def _home_name_ok(name):
    """家目录的名字：编号（默认），或者自己指定的用户名（config.USER_NAME_RE，2026-11-20 起）。"""
    if not name:
        return False
    if ID_RE.match(name) is not None:
        return True
    return (config.USER_NAME_RE.fullmatch(name) is not None and config.USER_LIKE_ID_RE.fullmatch(name) is None
            and name not in config.RESERVED_USERS)
NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")


class Unreadable(Exception):
    """why 是固定的英文词：missing（没有这个文件）、not-ours（不是普通文件、属主不对、太大）、unreadable（别的读不了）"""

    def __init__(self, why):
        super().__init__(why)
        self.why = why


def read_small(root, ws_id, parts, max_bytes):
    """读 <root>/<家目录名>/<parts...> 的内容（bytes）。ws_id 这里是家目录的名字（这一套的用户名，没指定就是编号）。
    parts 是固定的路径片段，最后一个是文件名。"""
    if not _home_name_ok(ws_id or "") or not parts or not all(NAME_RE.match(p) and p not in (".", "..") for p in parts):
        raise CtlError(errors.USAGE, "参数校验", "参数不合法")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = None
    try:
        fd = os.open(root, flags | os.O_DIRECTORY)
        home_uid = None
        for part in (ws_id, *parts[:-1]):
            nfd = os.open(part, flags | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = nfd
            if home_uid is None:
                home_uid = os.fstat(fd).st_uid
        f = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        raise Unreadable("missing")
    except OSError:
        raise Unreadable("unreadable")
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    try:
        st = os.fstat(f)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes or st.st_uid != home_uid:
            raise Unreadable("not-ours")
        data = os.read(f, max_bytes + 1)
        if len(data) > max_bytes:
            raise Unreadable("not-ours")
        return data
    except OSError:
        raise Unreadable("unreadable")
    finally:
        os.close(f)


PASSWORD_RE = re.compile(r"[A-Za-z0-9]{8}\Z")
_PASSWORD_WHY = {
    "missing": "还没有口令：这一套的环境还没安装好",
    "not-ours": "口令文件不对，没有读",
    "unreadable": "读不到口令",
    "format": "口令文件的内容不是 8 位字母数字，没有读",
}


def rdp_password(root, ws_id):
    """这一套的远程桌面口令（~/.config/workspace/rdp-password，ws-rdp-password 写的）。必须正好 8 位字母数字。"""
    try:
        text = read_small(root, ws_id, (".config", "workspace", "rdp-password"), 64).decode("ascii").strip()
    except Unreadable as exc:
        raise CtlError(errors.STEP_FAILED, "读取口令", _PASSWORD_WHY[exc.why])
    except UnicodeDecodeError:
        raise CtlError(errors.STEP_FAILED, "读取口令", _PASSWORD_WHY["format"])
    if not PASSWORD_RE.match(text):
        raise CtlError(errors.STEP_FAILED, "读取口令", _PASSWORD_WHY["format"])
    return text


# 微信桥写的 ~/.wxbridge/status.json（project/wxbridge/wxbridge_lib/bridge.py 的 write_status）。只认这些词，别的当 unknown
WXBRIDGE_STATES = ("starting", "running", "paused", "off", "no-window", "logged-out", "needs-calibration", "wrong-chat", "not-ready", "diag")
WXBRIDGE_WHYS = ("no-orca", "many-orca", "bad-config", "bad-worktree", "bad-targets", "no-peers")


def wxbridge_status(root, ws_id, now):
    """通讯区里微信桥的状态（设计 24 第 3.5 节：页面上的「微信状态」）。只取固定字段：
    state（上面那几个词；没有文件是 absent，读不了或看不懂是 unknown）、why（没连上工作区的原因词，没有是 None）、
    age（距上次更新的秒数，主循环正常每 10 秒左右写一次；读不到时间是 None）。不带别的内容。"""
    try:
        raw = read_small(root, ws_id, (".wxbridge", "status.json"), 4096)
    except Unreadable as exc:
        return {"state": "absent" if exc.why == "missing" else "unknown", "why": None, "age": None}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {"state": "unknown", "why": None, "age": None}
    if not isinstance(data, dict):
        return {"state": "unknown", "why": None, "age": None}
    state = data.get("state") if data.get("state") in WXBRIDGE_STATES else "unknown"
    why = data.get("why") if data.get("why") in WXBRIDGE_WHYS else None
    updated = data.get("updatedAt")
    age = None
    if isinstance(updated, int) and not isinstance(updated, bool):
        age = max(0, int(now) - updated)
    out = {"state": state, "why": why, "age": age}
    # 微信桥现在认几个号、管理页面的名单它读不读得懂（老版本的微信桥不写这两项，就不带）
    count = data.get("contacts")
    if isinstance(count, int) and not isinstance(count, bool) and 0 <= count <= 16:
        out["contacts"] = count
    # 认几个群（设计 27 D6-2；老版本的微信桥不写）
    count = data.get("groups")
    if isinstance(count, int) and not isinstance(count, bool) and 0 <= count <= 16:
        out["groups"] = count
    if data.get("contactsBad") is True:
        out["contactsBad"] = True
    # 人工模式开着没有（老版本的微信桥不写，就不带）
    if isinstance(data.get("manual"), bool):
        out["manual"] = data["manual"]
    return out
