"""命令行参数校验。sudoers 已经限定了参数格式，这里按同样的规则再校验一次。"""

import re
from dataclasses import dataclass
from typing import Optional

from .errors import UsageError

ID_RE = re.compile(r"ws0[1-8]", re.ASCII)
# 任何一个端口组的工作区端口（6768 到 6775、7768 到 7775、8768 到 8775、9768 到 9775）。
# 是不是这台服务器所在的那一组，要等读出端口组之后由 set-port 自己判断。
PORT_RE = re.compile(r"[6-9]7(?:6[89]|7[0-5])", re.ASCII)

NO_ARG = ("host-status", "allocate", "host-packages", "comm-packages", "fw-compat", "files-list", "port-group")
ID_ONLY = ("provision", "setup", "start", "stop", "status", "link", "rdp-password", "wxbridge-status", "set-egress", "clear-egress", "test-egress",
           "set-identity", "clear-identity", "set-resources", "set-contacts", "set-sshkey", "clear-sshkey", "files-info",
           "repair-agents")
DESTROY_OPTIONS = ("--keep-home", "--delete-home")
# set-component 编号 组件 on|off（设计 19）。组件和开关都是固定的词，sudoers 里逐条列出
COMPONENT_NAMES = ("desktop", "rdp", "files", "wxbridge")
COMPONENT_SWITCHES = ("on", "off")
# wxbridge-mode 编号 manual|auto：微信桥的人工模式 / 自动模式（管理页面详情里的开关）
WXBRIDGE_MODES = ("manual", "auto")
# orcalink 动作 通讯区编号（设计 25）。动作是固定的词；目标不在命令里，只认记录里通讯区创建时选定的那一个
ORCALINK_ACTIONS = ("add", "remove", "pair")
# agent 编号 动作 智能体：页面上每个智能体的安装、更新、卸载。都是固定的词，sudoers 里逐条列出
AGENT_ACTIONS = ("install", "update", "uninstall")
AGENT_NAMES = ("codex", "claude", "grok")
# filelink 动作 通讯区编号（设计 26）：文件互传通道。同样，目标只认记录里的那一个
FILELINK_ACTIONS = ("add", "remove", "key")
# compute 动作 编号（设计 29）：本地算力站。pair-file 和 set 的内容从标准输入读（一行 JSON）。
# register-key 只由 root 的 workspace-compute-register@wsNN.service 调用（读网关写的配对请求），sudoers 里没有它
COMPUTE_ACTIONS = ("pair-file", "set", "remove", "revoke-pair", "status", "register-key")


@dataclass(frozen=True)
class Command:
    name: str
    ws_id: Optional[str] = None
    option: Optional[str] = None
    port: Optional[int] = None
    component: Optional[str] = None


def parse_id(text):
    if not isinstance(text, str) or not ID_RE.fullmatch(text):
        raise UsageError("编号必须是 ws01 到 ws08")
    return text


def parse_port(text):
    if not isinstance(text, str) or not PORT_RE.fullmatch(text):
        raise UsageError("端口不对：只能是 6768 到 6775，换了端口组的是 7768 到 7775 这样的")
    return int(text)


def parse_args(argv):
    if not argv:
        raise UsageError("缺少子命令")
    name, rest = argv[0], list(argv[1:])

    if name in NO_ARG:
        if rest:
            raise UsageError("该子命令不接受参数")
        return Command(name)

    if name in ID_ONLY:
        if len(rest) != 1:
            raise UsageError("该子命令只接受一个编号")
        return Command(name, parse_id(rest[0]))

    if name == "destroy":
        if len(rest) != 2 or rest[1] not in DESTROY_OPTIONS:
            raise UsageError("destroy 需要编号和 --keep-home 或 --delete-home 之一")
        return Command(name, parse_id(rest[0]), option=rest[1])

    if name == "set-port":
        if len(rest) != 2:
            raise UsageError("set-port 需要编号和端口")
        return Command(name, parse_id(rest[0]), port=parse_port(rest[1]))

    if name == "set-component":
        if len(rest) != 3 or rest[1] not in COMPONENT_NAMES or rest[2] not in COMPONENT_SWITCHES:
            raise UsageError("set-component 需要编号、desktop|rdp|files|wxbridge 之一、on|off 之一")
        return Command(name, parse_id(rest[0]), option=rest[2], component=rest[1])

    if name == "wxbridge-mode":
        if len(rest) != 2 or rest[1] not in WXBRIDGE_MODES:
            raise UsageError("wxbridge-mode 需要编号和 manual|auto 之一")
        return Command(name, parse_id(rest[0]), option=rest[1])

    if name == "agent":
        if len(rest) != 3 or rest[1] not in AGENT_ACTIONS or rest[2] not in AGENT_NAMES:
            raise UsageError("agent 需要编号、install|update|uninstall 之一、codex|claude|grok 之一")
        return Command(name, parse_id(rest[0]), option=rest[1], component=rest[2])

    if name == "orcalink":
        if len(rest) != 2 or rest[0] not in ORCALINK_ACTIONS:
            raise UsageError("orcalink 需要 add|remove|pair 之一和一个通讯区编号")
        return Command(name, parse_id(rest[1]), option=rest[0])

    if name == "filelink":
        if len(rest) != 2 or rest[0] not in FILELINK_ACTIONS:
            raise UsageError("filelink 需要 add|remove|key 之一和一个通讯区编号")
        return Command(name, parse_id(rest[1]), option=rest[0])

    if name == "compute":
        if len(rest) != 2 or rest[0] not in COMPUTE_ACTIONS:
            raise UsageError("compute 需要 pair-file|set|remove|revoke-pair|status|register-key 之一和一个工作区编号")
        return Command(name, parse_id(rest[1]), option=rest[0])

    raise UsageError("未知子命令")
