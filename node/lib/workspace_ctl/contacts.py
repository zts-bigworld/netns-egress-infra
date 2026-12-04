"""set-contacts：通讯区的微信号名单（设计 24 D5）和微信群（设计 27 D6-2）。管理页面上改，微信桥读控制目录里的 contacts.json。

标准输入一行 JSON：{"contacts": [{"name": 备注名, "agent": "claude" | "codex"}, …], "groups": [{"name": 群名, "self": 小号在群里的名字,
"members": [成员名…], "agent": …}, …]}。微信号 1 到 5 个，群 0 到 5 个（分开算）；groups 可以不给（就是没有群）。
名字是小号给对方设的备注、群名、群里显示的名字，只用来认对话和发话人，不进命令行、不进日志。
新保存的名字都不许有括号（群的标题是「群名(人数)」）；已经存着的老名字不受影响，下次保存时再改。
"""
import json

from . import config, errors, features, role
from .errors import CtlError, UsageError
from .state import check_contacts, check_groups, no_brackets

STEP = "微信号"
# 5 个号、5 个群、每群 10 个 32 字的成员名（汉字 3 字节）也放得下
MAX_REQUEST_BYTES = 16384


def parse_request(text):
    if not text:
        raise UsageError("没有名单")
    try:
        value = json.loads(text)
    except ValueError:
        raise UsageError("名单不是 JSON")
    if type(value) is not dict or set(value) not in ({"contacts"}, {"contacts", "groups"}):
        raise UsageError("名单格式不对")
    got = check_contacts(value["contacts"])
    if got is None or not all(no_brackets(c["name"]) for c in got):
        raise UsageError("名单不对：1 到 %d 个，名字 1 到 %d 个字、不重复、不能有括号，智能体是 claude 或 codex"
                         % (config.CONTACTS_MAX, config.CONTACT_MAX_CHARS) + "；模型只能是字母、数字、点、下划线、连字符；强度要是这个智能体认的")
    groups = check_groups(value.get("groups", []), got)
    if groups is None:
        raise UsageError("群不对：最多 %d 个群；群名、小号在群里的名字、成员名 1 到 %d 个字、不能有括号，"
                         "群名不能和别的群、微信号重名；每个群 1 到 %d 个成员、不重复"
                         % (config.GROUPS_MAX, config.CONTACT_MAX_CHARS, config.GROUP_MEMBERS_MAX))
    return got, groups


def check_features(feats, rec, contacts, groups):
    """装机时没选的那一样（设计 28），名单不能改：页面上那一块是藏起来的，原样带回记录里的名单（以后再勾上时还在）。
    改了就拒绝，什么也不写。"""
    if not feats["comm"]:
        raise CtlError(errors.PRECONDITION, STEP, features.describe(feats))
    if not feats["private"] and contacts != current_contacts(rec):
        raise CtlError(errors.PRECONDITION, STEP, "这台服务器的通讯区没有装私聊，微信号不能改")
    if not feats["group"] and groups != (rec.get("groups") or []):
        raise CtlError(errors.PRECONDITION, STEP, "这台服务器的通讯区没有装群聊，微信群不能改")


def current_contacts(rec):
    """记录里现在的微信号名单（老记录只有 contact：就是它一个、默认 Claude，和 state 里补的一样）。"""
    return rec.get("contacts") or ([{"name": rec["contact"], "agent": "claude"}] if rec.get("contact") else [])


def set_contacts(cmd, ctx):
    ws_id = cmd.ws_id
    rec = ctx.store.get(ws_id)
    if rec is None:
        raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
    if not role.is_comm(rec):
        raise CtlError(errors.PRECONDITION, STEP, "只有通讯区有微信号名单")
    contacts, groups = parse_request(ctx.read_request(MAX_REQUEST_BYTES))
    check_features(features.read(ctx.files), rec, contacts, groups)
    rec = ctx.store.set_contacts(ws_id, contacts, groups)
    try:
        role.sync_control(ctx, ws_id, rec)
    except OSError:
        raise CtlError(errors.STEP_FAILED, STEP, "名单记下了，但没能写给微信桥（下次启动通讯区时会补上）")
    return {"id": ws_id, "contacts": rec["contacts"], "groups": rec["groups"]}
