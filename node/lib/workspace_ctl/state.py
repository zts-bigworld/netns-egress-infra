"""state.json 的读写。

文件在 root 专用目录里。派生字段（user、home、网段、网卡、单元名）每次按编号重算，
不采用文件里的值。端口超出范围或文件无法按约定解析时，视为记录损坏。
"""

import errno
import json
import os
import re
import time
from contextlib import contextmanager

from . import config, errors
from .errors import CtlError
from .runner import Files

STEP_CHECK = "状态文件校验"
MSG_CHECK = "状态文件校验失败"
MSG_TRANSITION = "不允许的状态转换"

STATES = (
    "allocating",
    "provisioning",
    "stopped",
    "starting",
    "running",
    "stopping",
    "failed",
    "destroying",
    "destroyed",
)

# 写入 failedStep 的只能是这些固定词，避免把外部输出或链接写进状态文件。
STEPS = frozenset((
    "用户",
    "无 sudo 检查",
    "生成脚本",
    "单元文件冲突",
    "生成单元",
    "重载 systemd",
    "渲染",
    "网络",
    "网络隔离",
    "工作区服务",
    "环境变量",
    "端口",
    "转发",
    "启用单元",
    "停止转发",
    "停止服务",
    "停止网络",
    "停用单元",
    "删除网络",
    "删除单元文件",
    "删除用户",
    "读取链接",
    "清点资源",
    "整机软件包",
    "环境安装",
    "桌面服务",
    "桌面转发",
    "代理出口",
    "环境特征",
    "内部错误",
    "对账",
    STEP_CHECK,
))

# 相同状态允许再写一次（更新时间）。这里只列发生变化的方向。
_ALLOWED = {
    None: {"allocating"},
    "allocating": {"provisioning", "failed", "destroying"},
    "provisioning": {"stopped", "failed", "destroying"},
    "stopped": {"provisioning", "starting", "stopping", "destroying", "failed"},
    "starting": {"running", "failed", "stopping", "destroying"},
    "running": {"starting", "stopping", "destroying", "failed"},
    "stopping": {"stopped", "failed", "destroying"},
    "failed": {"provisioning", "starting", "stopping", "destroying"},
    "destroying": {"destroyed", "failed"},
    "destroyed": {"destroying"},
}

_TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", re.ASCII)
_PUBLIC = (
    "id", "user", "home", "netns", "cidr", "hostIp", "nsIp", "hostVeth",
    "port", "units", "state", "failedStep", "homeKept", "createdAt", "updatedAt",
    "cpus", "memoryMB", "setupVersion", "setupMissing",
    "egressType", "egressHost", "egressPort", "egressAuth",
    "identity", "components", "role", "target", "contact", "contacts", "groups", "link", "xfer",
)

# 可以单独开关的组件（设计 19）：桌面（含 xrdp、远程桌面转发、浏览器桌面）、远程桌面入口（xrdp + 转发）、文件通道。
# 记的是管理员的选择：关掉的在以后的启动、服务器重启后都保持关闭。老记录没有这个字段，就是全开。
# 微信桥只有通讯区有（设计 24）；记录里每套都有这一项，工作区的永远是开着
COMPONENTS = ("desktop", "rdp", "files", "wxbridge")
_COMPONENTS_BEFORE_WXBRIDGE = ("desktop", "rdp", "files")

# 资源的取值范围只在这里做「写得对不对」的检查；能不能分得出去（整机有多少）由 resources.validate 判断。
_MAX_CPUS = 1024
_MAX_MEMORY_MB = 16 * 1024 * 1024


def _resource(raw, key, default, low, high):
    """没有这个字段（老记录）就是原来写死的默认值；有就必须是范围内的整数。"""
    if key not in raw:
        return default
    value = raw[key]
    if type(value) is not int or not (low <= value <= high):
        _fail_check()
    return value


def valid_user(ws_id, user):
    """这一套的用户名合不合规矩（只看写法，不看系统里有没有）：就是编号本身，或者符合 USER_NAME_RE、不像编号、不是系统账号的名字。
    系统里已经有的用户由 allocate 拒绝；建出来的用户带本系统的标记（provision），删之前核对标记（destroy）。"""
    if user == ws_id:
        return True
    return (isinstance(user, str) and config.USER_NAME_RE.fullmatch(user) is not None
            and config.USER_LIKE_ID_RE.fullmatch(user) is None and user not in config.RESERVED_USERS)


def derive(ws_id, user=None):
    """由编号算出的字段。ws02 → 网段 10.200.1.0/24。user 是这一套的 Linux 用户名（自己指定的），没给就是编号；
    只影响 user 和 home，单元名、网络、文件通道用户（wsNNf）都按编号。要用 user、home 的地方用 derive_for 或传记录里的 user。"""
    if ws_id not in config.IDS:
        raise CtlError(errors.STEP_FAILED, STEP_CHECK, MSG_CHECK)
    user = ws_id if user is None else user
    if not valid_user(ws_id, user):
        raise CtlError(errors.STEP_FAILED, STEP_CHECK, MSG_CHECK)
    number = int(ws_id[2:])
    octet = number - 1
    return {
        "id": ws_id,
        "user": user,
        "home": "/home/" + user,
        "netns": ws_id,
        "cidr": "10.200.%d.0/24" % octet,
        "hostIp": "10.200.%d.1" % octet,
        "nsIp": "10.200.%d.2" % octet,
        "hostVeth": "veth-" + ws_id,
        "units": (
            "%s-net.service" % ws_id,
            "%s.service" % ws_id,
            "%s-proxy.service" % ws_id,
        ),
        # 桌面相关的单元不放进 units：lifecycle、destroy、setport 都按位置取那三个。
        "slice": "%s.slice" % ws_id,
        "setupUnit": "%s-setup.service" % ws_id,
        "desktopUnit": "%s-desktop.service" % ws_id,
        "rdpUnit": "%s-rdp.service" % ws_id,
        "xrdpUnit": "%s-xrdp.service" % ws_id,
        "novncUnit": "%s-novnc.service" % ws_id,
        # Orca 通道（设计 25）：通讯区命名空间里的本机转发，和配对用的一次性单元
        "linkUnit": "%s-orcalink.service" % ws_id,
        "pairUnit": "%s-orcapair.service" % ws_id,
        "xferKeyUnit": "%s-xferkey.service" % ws_id,
        "novncPort": config.NOVNC_PORT_BASE + octet,
        "rdpDir": "%s/%s" % (config.RDP_DIR, ws_id),
        "rdpPort": config.RDP_PORT_BASE + octet,
        "filesUnit": "%s-files.service" % ws_id,
        "filesUser": ws_id + config.FILES_USER_SUFFIX,
        "filesHome": "%s/%s" % (config.FILES_HOME_DIR, ws_id),
        "aclUnit": "%s-acl.service" % ws_id,
        "aclTimer": "%s-acl.timer" % ws_id,
        "sshDir": "%s/%s" % (config.SSH_DIR, ws_id),
        "egressUnit": "%s-egress.service" % ws_id,
        "egressConf": "%s/%s.conf" % (config.EGRESS_DIR, ws_id),
        "egressRules": "%s/%s.nft" % (config.EGRESS_DIR, ws_id),
        "identityDir": "%s/%s" % (config.IDENTITY_DIR, ws_id),
        "scriptDir": config.ETC_DIR + "/" + ws_id,
        "octet": octet,
    }


def derive_for(ctx, ws_id):
    """按记录里的用户名算这一套的字段（没有记录、老记录没写用户名，就是编号）。"""
    rec = ctx.store.get(ws_id)
    return derive(ws_id, rec.get("user") if rec else None)


def _fail_check():
    raise CtlError(errors.STEP_FAILED, STEP_CHECK, MSG_CHECK)


def _setup_missing(raw):
    """没装上的智能体：只能是固定名字的集合，按固定顺序，不重复。老记录没有这个字段。"""
    if "setupMissing" not in raw:
        return []
    value = raw["setupMissing"]
    if type(value) is not list or any(type(item) is not str for item in value):
        _fail_check()
    if any(item not in config.AGENT_IDS for item in value) or len(set(value)) != len(value):
        _fail_check()
    return [item for item in config.AGENT_IDS if item in value]


def _egress_fields(raw):
    """代理出口的摘要：类型、地址、端口、有没有账号。账号口令本身不在这里（在 root 专用的配置文件里）。
    老记录没有这些字段，就是没配代理。要么全有、要么全没有。"""
    kind = raw.get("egressType")
    if kind is None:
        if raw.get("egressHost") is not None or raw.get("egressPort") is not None or raw.get("egressAuth") not in (None, False):
            _fail_check()
        return None, None, None, False
    host = raw.get("egressHost")
    port = raw.get("egressPort")
    auth = raw.get("egressAuth", False)
    if kind not in config.EGRESS_TYPES or type(auth) is not bool:
        _fail_check()
    if type(host) is not str or not (1 <= len(host) <= 253) or any(ord(ch) < 33 or ord(ch) > 126 for ch in host):
        _fail_check()
    if type(port) is not int or not (1 <= port <= 65535):
        _fail_check()
    return kind, host, port, auth


_IDENTITY_KEYS = frozenset(("timezone", "locale", "screen", "machineIdSet"))


def _components(raw):
    value = raw.get("components")
    if value is None:
        return {name: True for name in COMPONENTS}
    if type(value) is dict and set(value) == set(_COMPONENTS_BEFORE_WXBRIDGE):
        value = {**value, "wxbridge": True}  # 升级前写下的记录
    if type(value) is not dict or set(value) != set(COMPONENTS) or any(type(v) is not bool for v in value.values()):
        _fail_check()
    return {name: value[name] for name in COMPONENTS}


def _identity_fields(raw):
    """环境特征的摘要：时区、语言、分辨率、machine-id 有没有设过。machine-id 本身不在这里（在 root 专用的目录里）。
    老记录没有这个字段，就是没设置过（和主机一样）。"""
    value = raw.get("identity")
    if value is None:
        return None
    if type(value) is not dict or set(value) != _IDENTITY_KEYS or type(value["machineIdSet"]) is not bool:
        _fail_check()
    for key in ("timezone", "locale", "screen"):
        text = value[key]
        if type(text) is not str or not (1 <= len(text) <= 64) or any(ord(ch) < 33 or ord(ch) > 126 for ch in text):
            _fail_check()
    return {key: value[key] for key in ("timezone", "locale", "screen", "machineIdSet")}


def _role_fields(ws_id, raw):
    """类型（设计 24）。老记录没有这几个字段，就是工作区。通讯区必须有目标（另一个编号）和主控名。"""
    role = raw.get("role", config.ROLE_WORK)
    if role not in config.ROLES:
        _fail_check()
    target, contact = raw.get("target"), raw.get("contact")
    if role == config.ROLE_WORK:
        if target is not None or contact is not None:
            _fail_check()
        return role, None, None
    if type(target) is not str or target not in config.IDS or target == ws_id:
        _fail_check()
    if (type(contact) is not str or not (1 <= len(contact) <= config.CONTACT_MAX_CHARS)
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in contact)):
        _fail_check()
    return role, target, contact


def valid_contact_name(text):
    """和 resources.valid_contact（创建时的主控名）一样：1 到 32 个字，没有控制字符、首尾空白、斜杠和反斜杠。"""
    return (type(text) is str and 1 <= len(text) <= config.CONTACT_MAX_CHARS and text == text.strip()
            and not any(ord(ch) < 32 or ord(ch) == 127 or ch in "/\\" for ch in text))


def check_contacts(value):
    """微信号名单（设计 24 D5）：1 到 CONTACTS_MAX 个 {"name": 备注名, "agent": claude|codex}，名字不重复。
    合法返回规范化的新列表，不合法返回 None。"""
    if type(value) is not list or not (1 <= len(value) <= config.CONTACTS_MAX):
        return None
    out, seen = [], set()
    for item in value:
        if type(item) is not dict or not set(item) <= {"name", "agent", "model", "effort"}:
            return None
        name, agent = item.get("name"), item.get("agent", "claude")
        if not valid_contact_name(name) or agent not in config.CONTACT_AGENTS or name.lower() in seen:
            return None
        model, effort = item.get("model") or None, item.get("effort") or None
        if model is not None and (type(model) is not str or not re.fullmatch(config.CONTACT_MODEL_RE, model)):
            return None
        if effort is not None and effort not in config.CONTACT_EFFORTS[agent]:
            return None
        seen.add(name.lower())
        entry = {"name": name, "agent": agent}
        if model:
            entry["model"] = model
        if effort:
            entry["effort"] = effort
        out.append(entry)
    return out


def no_brackets(text):
    return type(text) is str and not any(ch in config.NAME_BRACKETS for ch in text)


def check_groups(value, contacts):
    """微信群（设计 27 D6-2）：[{"name": 群名, "self": 小号在群里的名字, "members": [成员名…], "agent", 可选 "model"、"effort"}]。
    名字照微信号的规则、不许有括号；群名之间、群名和微信号之间都不重复（不分大小写：微信桥按名字认对话、按名字发）；
    成员 1 到 GROUP_MEMBERS_MAX 个、不重复；群最多 GROUPS_MAX 个（和微信号分开算）。contacts 是已经查过的微信号名单。
    合法返回规范化的新列表，不合法返回 None。"""
    if type(value) is not list or type(contacts) is not list or len(value) > config.GROUPS_MAX:
        return None
    taken = {c["name"].lower() for c in contacts}
    out = []
    for item in value:
        if type(item) is not dict or not {"name", "self", "members"} <= set(item) <= {"name", "self", "members", "agent", "model", "effort"}:
            return None
        name, me, members = item.get("name"), item.get("self"), item.get("members")
        agent = item.get("agent", "claude")
        if not (valid_contact_name(name) and no_brackets(name)) or name.lower() in taken:
            return None
        if not (valid_contact_name(me) and no_brackets(me)) or agent not in config.CONTACT_AGENTS:
            return None
        if type(members) is not list or not (1 <= len(members) <= config.GROUP_MEMBERS_MAX):
            return None
        seen = set()
        for m in members:
            if not (valid_contact_name(m) and no_brackets(m)) or m.lower() in seen:
                return None
            seen.add(m.lower())
        model, effort = item.get("model") or None, item.get("effort") or None
        if model is not None and (type(model) is not str or not re.fullmatch(config.CONTACT_MODEL_RE, model)):
            return None
        if effort is not None and effort not in config.CONTACT_EFFORTS[agent]:
            return None
        taken.add(name.lower())
        entry = {"name": name, "self": me, "members": list(members), "agent": agent}
        if model:
            entry["model"] = model
        if effort:
            entry["effort"] = effort
        out.append(entry)
    return out


def _groups_fields(role, contacts, raw):
    """通讯区的微信群（设计 27 D6-2）。老记录没有，就是没有群。工作区没有这一项。"""
    if role != config.ROLE_COMM:
        if raw.get("groups") is not None:
            _fail_check()
        return None
    if raw.get("groups") is None:
        return []
    got = check_groups(raw["groups"], contacts)
    if got is None:
        _fail_check()
    return got


def _contacts_fields(role, contact, raw):
    """通讯区的微信号名单。老记录只有一个 contact（创建时填的主控名）：就是只有它一个、默认 Claude。"""
    if role != config.ROLE_COMM:
        if raw.get("contacts") is not None:
            _fail_check()
        return None
    if raw.get("contacts") is None:
        return [{"name": contact, "agent": "claude"}]
    got = check_contacts(raw["contacts"])
    if got is None or got[0]["name"] != contact:
        _fail_check()
    return got


def _link_fields(role, raw):
    """Orca 通道（设计 25）。工作区没有；通讯区有 enabled（管理员开通了）和 paired（配对命令成功过）。
    老的通讯区记录没有这个字段，就是没开通、没配对。"""
    value = raw.get("link")
    if role == config.ROLE_WORK:
        if value is not None:
            _fail_check()
        return None
    if value is None:
        return {"enabled": False, "paired": False}
    if type(value) is not dict or set(value) != {"enabled", "paired"} or any(type(v) is not bool for v in value.values()):
        _fail_check()
    if value["paired"] and not value["enabled"]:
        _fail_check()
    return {"enabled": value["enabled"], "paired": value["paired"]}


def _xfer_fields(role, raw):
    """文件互传通道（设计 26）。工作区没有；通讯区有 enabled（管理员开通了）和 keyed（钥匙已交给通讯区）。
    老的通讯区记录没有这个字段，就是没开通、没交钥匙。"""
    value = raw.get("xfer")
    if role == config.ROLE_WORK:
        if value is not None:
            _fail_check()
        return None
    if value is None:
        return {"enabled": False, "keyed": False}
    if type(value) is not dict or set(value) != {"enabled", "keyed"} or any(type(v) is not bool for v in value.values()):
        _fail_check()
    if value["keyed"] and not value["enabled"]:
        _fail_check()
    return {"enabled": value["enabled"], "keyed": value["keyed"]}


def _normalize(ws_id, raw):
    if ws_id not in config.IDS or not isinstance(raw, dict):
        _fail_check()
    port = raw.get("port")
    # 记录里可以是任何一组的端口：换了端口组之后、port-group 把它挪过来之前，记录也要读得出来
    if config.group_of_port(port) is None:
        _fail_check()
    state = raw.get("state")
    if state not in STATES:
        _fail_check()
    failed = raw.get("failedStep", None)
    if failed is not None and failed not in STEPS:
        _fail_check()
    if "homeKept" in raw and type(raw.get("homeKept")) is not bool:
        _fail_check()
    setup_version = _resource(raw, "setupVersion", 0, 0, 1000)
    setup_missing = _setup_missing(raw)
    egress_type, egress_host, egress_port, egress_auth = _egress_fields(raw)
    identity = _identity_fields(raw)
    components = _components(raw)
    cpus = _resource(raw, "cpus", config.DEFAULT_CPUS, 1, _MAX_CPUS)
    memory_mb = _resource(raw, "memoryMB", config.DEFAULT_MEMORY_MB, 1, _MAX_MEMORY_MB)
    role, target, contact = _role_fields(ws_id, raw)
    contacts = _contacts_fields(role, contact, raw)
    groups = _groups_fields(role, contacts, raw)
    link = _link_fields(role, raw)
    xfer = _xfer_fields(role, raw)
    created = raw.get("createdAt")
    updated = raw.get("updatedAt")
    if not isinstance(created, str) or _TIME_RE.fullmatch(created) is None:
        _fail_check()
    if not isinstance(updated, str) or _TIME_RE.fullmatch(updated) is None:
        _fail_check()
    user = raw.get("user", ws_id)
    if not valid_user(ws_id, user):
        _fail_check()
    rec = derive(ws_id, user)
    rec.update({
        "port": port,
        "state": state,
        "failedStep": failed,
        "homeKept": raw.get("homeKept", False),
        "cpus": cpus,
        "memoryMB": memory_mb,
        "setupVersion": setup_version,
        "setupMissing": setup_missing,
        "egressType": egress_type,
        "egressHost": egress_host,
        "egressPort": egress_port,
        "egressAuth": egress_auth,
        "identity": identity,
        "components": components,
        "role": role,
        "target": target,
        "contact": contact,
        "contacts": contacts,
        "groups": groups,
        "link": link,
        "xfer": xfer,
        "createdAt": created,
        "updatedAt": updated,
    })
    return rec


def _public(rec):
    return {key: rec[key] for key in _PUBLIC}


class Store:
    def __init__(self, state_dir=None, run_dir=None, clock=None, files=None):
        self.state_dir = state_dir or config.STATE_DIR
        self.run_dir = run_dir or config.RUN_DIR
        self.clock = clock or time.time
        self.files = files or Files()
        self.state_path = os.path.join(self.state_dir, "state.json")
        self.alloc_lock_path = os.path.join(self.state_dir, "alloc.lock")
        self.state_lock_path = os.path.join(self.state_dir, "state.lock")

    def _now(self):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.clock()))

    def _empty(self):
        return {"version": 1, "workspaces": {}}

    def _usable_dir(self, path):
        if os.path.islink(path):
            _fail_check()
        return os.path.isdir(path)

    def load(self):
        if not self._usable_dir(self.state_dir):
            return self._empty()
        try:
            blob = self.files.read_nofollow(self.state_path)
        except OSError:
            _fail_check()
        if blob is None:
            return self._empty()
        try:
            data = json.loads(blob.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            _fail_check()
        if not isinstance(data, dict) or data.get("version") != 1:
            _fail_check()
        raw_ws = data.get("workspaces")
        if not isinstance(raw_ws, dict):
            _fail_check()
        workspaces = {}
        for key, raw in raw_ws.items():
            workspaces[key] = _normalize(key, raw)
        return {"version": 1, "workspaces": workspaces}

    def _save(self, doc):
        clean = {"version": 1, "workspaces": {}}
        for ws_id in sorted(doc["workspaces"]):
            clean["workspaces"][ws_id] = _public(doc["workspaces"][ws_id])
        payload = (json.dumps(clean, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        try:
            self.files.write_atomic(self.state_dir, "state.json", payload, 0o640, group="wsmgr")
        except OSError:
            _fail_check()

    @contextmanager
    def _state_lock(self):
        if not self._usable_dir(self.state_dir):
            raise CtlError(errors.PRECONDITION, "状态目录", "状态目录不存在")
        with self.files.exclusive_lock(self.state_lock_path, blocking=True):
            yield

    def _mutate(self, fn):
        with self._state_lock():
            doc = self.load()
            fn(doc)
            self._save(doc)

    def get(self, ws_id):
        rec = self.load()["workspaces"].get(ws_id)
        return None if rec is None else dict(rec)

    def records(self):
        return {key: dict(rec) for key, rec in self.load()["workspaces"].items()}

    def create(self, ws_id, port, cpus=None, memory_mb=None, role=None, target=None, contact=None, user=None):
        if ws_id not in config.IDS or type(port) is not int:
            _fail_check()
        if user is not None and not valid_user(ws_id, user):
            _fail_check()
        if not (config.PORT_MIN <= port <= config.PORT_MAX):
            _fail_check()
        cpus = config.DEFAULT_CPUS if cpus is None else cpus
        memory_mb = config.DEFAULT_MEMORY_MB if memory_mb is None else memory_mb
        for number, high in ((cpus, _MAX_CPUS), (memory_mb, _MAX_MEMORY_MB)):
            if type(number) is not int or not (1 <= number <= high):
                _fail_check()

        def mut(doc):
            if ws_id in doc["workspaces"]:
                raise CtlError(errors.NO_RESOURCE, "分配", "没有空闲的编号或端口")
            now = self._now()
            raw = {
                "port": port,
                "state": "allocating",
                "failedStep": None,
                "homeKept": False,
                "cpus": cpus,
                "memoryMB": memory_mb,
                "createdAt": now,
                "updatedAt": now,
            }
            if user is not None:
                if any(rec.get("user") == user for key, rec in doc["workspaces"].items() if key != ws_id):
                    raise CtlError(errors.PRECONDITION, "分配", "这个用户名已经有别的工作区在用")
                raw["user"] = user
            if role == config.ROLE_COMM:
                raw.update({"role": role, "target": target, "contact": contact})
            elif role not in (None, config.ROLE_WORK):
                _fail_check()
            doc["workspaces"][ws_id] = _normalize(ws_id, raw)

        self._mutate(mut)
        return self.get(ws_id)

    def set_state(self, ws_id, new_state, failed_step=None, port=None, home_kept=None,
                  setup_version=None, setup_missing=None):
        if new_state not in STATES:
            _fail_check()
        if setup_version is not None and (type(setup_version) is not int or not (0 <= setup_version <= 1000)):
            _fail_check()
        if failed_step is not None and failed_step not in STEPS:
            _fail_check()
        if home_kept is not None and type(home_kept) is not bool:
            _fail_check()
        if port is not None and config.group_of_port(port) is None:
            _fail_check()

        def mut(doc):
            rec = doc["workspaces"].get(ws_id)
            if rec is None:
                raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
            old = rec["state"]
            if new_state != old and new_state not in _ALLOWED.get(old, ()):
                raise CtlError(errors.STEP_FAILED, "状态转换", MSG_TRANSITION)
            rec["state"] = new_state
            rec["updatedAt"] = self._now()
            if new_state == "failed":
                rec["failedStep"] = failed_step or "内部错误"
            else:
                rec["failedStep"] = None if failed_step is None else failed_step
            if port is not None:
                rec["port"] = port
            if home_kept is not None:
                rec["homeKept"] = home_kept
            if setup_version is not None:
                rec["setupVersion"] = setup_version
            if setup_missing is not None:
                rec["setupMissing"] = list(setup_missing)
            doc["workspaces"][ws_id] = _normalize(ws_id, rec)

        self._mutate(mut)
        return self.get(ws_id)

    def set_contacts(self, ws_id, contacts, groups=None):
        """换通讯区的微信号名单（设计 24 D5）和微信群（设计 27 D6-2，没给就是没有群：名单整个换）。
        第一个号的名字同时记成 contact（老字段，创建时填的主控名）。"""
        got = check_contacts(contacts)
        got_groups = check_groups([] if groups is None else groups, got) if got is not None else None
        if got is None or got_groups is None:
            _fail_check()

        def mut(doc):
            rec = doc["workspaces"].get(ws_id)
            if rec is None:
                raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
            if rec.get("role") != config.ROLE_COMM:
                raise CtlError(errors.PRECONDITION, "状态", "只有通讯区有微信号名单")
            rec["contacts"] = got
            rec["groups"] = got_groups
            rec["contact"] = got[0]["name"]
            rec["updatedAt"] = self._now()
            doc["workspaces"][ws_id] = _normalize(ws_id, rec)

        self._mutate(mut)
        return self.get(ws_id)

    def set_link(self, ws_id, enabled=None, paired=None):
        """记下通讯区的 Orca 通道状态（设计 25）。只有通讯区有；关掉通道（enabled=False）时 paired 一并清成假。
        不改工作区的状态，只更新时间。"""
        for flag in (enabled, paired):
            if flag is not None and type(flag) is not bool:
                _fail_check()

        def mut(doc):
            rec = doc["workspaces"].get(ws_id)
            if rec is None:
                raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
            if rec.get("role") != config.ROLE_COMM:
                raise CtlError(errors.PRECONDITION, "状态", "只有通讯区有 Orca 通道")
            link = dict(rec.get("link") or {"enabled": False, "paired": False})
            if enabled is not None:
                link["enabled"] = enabled
                if not enabled:
                    link["paired"] = False
            if paired is not None:
                link["paired"] = paired
            rec["link"] = link
            rec["updatedAt"] = self._now()
            doc["workspaces"][ws_id] = _normalize(ws_id, rec)

        self._mutate(mut)
        return self.get(ws_id)

    def set_xfer(self, ws_id, enabled=None, keyed=None):
        """记下通讯区的文件互传通道状态（设计 26）。只有通讯区有；关掉通道（enabled=False）时 keyed 一并清成假。"""
        for flag in (enabled, keyed):
            if flag is not None and type(flag) is not bool:
                _fail_check()

        def mut(doc):
            rec = doc["workspaces"].get(ws_id)
            if rec is None:
                raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
            if rec.get("role") != config.ROLE_COMM:
                raise CtlError(errors.PRECONDITION, "状态", "只有通讯区有文件通道")
            xfer = dict(rec.get("xfer") or {"enabled": False, "keyed": False})
            if enabled is not None:
                xfer["enabled"] = enabled
                if not enabled:
                    xfer["keyed"] = False
            if keyed is not None:
                xfer["keyed"] = keyed
            rec["xfer"] = xfer
            rec["updatedAt"] = self._now()
            doc["workspaces"][ws_id] = _normalize(ws_id, rec)

        self._mutate(mut)
        return self.get(ws_id)

    def set_resources(self, ws_id, cpus, memory_mb):
        """改这一套的核数和内存。不改工作区的状态，只更新时间；数值的范围检查在 resources.validate，这里只挡明显不对的类型。"""
        for number, high in ((cpus, _MAX_CPUS), (memory_mb, _MAX_MEMORY_MB)):
            if type(number) is not int or number < 1 or number > high:
                _fail_check()

        def mut(doc):
            rec = doc["workspaces"].get(ws_id)
            if rec is None:
                raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
            rec["cpus"], rec["memoryMB"] = cpus, memory_mb
            rec["updatedAt"] = self._now()
            doc["workspaces"][ws_id] = _normalize(ws_id, rec)

        self._mutate(mut)
        return self.get(ws_id)

    def set_egress(self, ws_id, kind=None, host=None, port=None, auth=False):
        """记下（或清掉，kind=None）这一套的代理出口摘要。不改工作区的状态，只更新时间。"""
        def mut(doc):
            rec = doc["workspaces"].get(ws_id)
            if rec is None:
                raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
            rec["egressType"], rec["egressHost"], rec["egressPort"], rec["egressAuth"] = kind, host, port, auth
            rec["updatedAt"] = self._now()
            doc["workspaces"][ws_id] = _normalize(ws_id, rec)

        self._mutate(mut)
        return self.get(ws_id)

    def set_identity(self, ws_id, summary=None):
        """记下（或清掉，summary=None）这一套的环境特征摘要。不改工作区的状态，只更新时间。"""
        def mut(doc):
            rec = doc["workspaces"].get(ws_id)
            if rec is None:
                raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
            rec["identity"] = None if summary is None else dict(summary)
            rec["updatedAt"] = self._now()
            doc["workspaces"][ws_id] = _normalize(ws_id, rec)

        self._mutate(mut)
        return self.get(ws_id)

    def set_component(self, ws_id, name, on):
        """记下管理员对某个组件的选择（开或关）。不改工作区的状态，只更新时间。"""
        if name not in COMPONENTS or type(on) is not bool:
            _fail_check()

        def mut(doc):
            rec = doc["workspaces"].get(ws_id)
            if rec is None:
                raise CtlError(errors.NOT_FOUND, "状态", "编号不存在")
            comps = _components(rec)
            comps[name] = on
            rec["components"] = comps
            rec["updatedAt"] = self._now()
            doc["workspaces"][ws_id] = _normalize(ws_id, rec)

        self._mutate(mut)
        return self.get(ws_id)

    def delete(self, ws_id):
        def mut(doc):
            doc["workspaces"].pop(ws_id, None)

        self._mutate(mut)

    def ensure_run_dir(self):
        path = self.run_dir
        if os.path.islink(path):
            raise CtlError(errors.STEP_FAILED, "编号锁", "运行锁目录不可用")
        if not os.path.isdir(path):
            try:
                os.mkdir(path, 0o700)
            except FileExistsError:
                pass
        try:
            self.files.chmod_dir_nofollow(path, 0o700)
        except OSError:
            raise CtlError(errors.STEP_FAILED, "编号锁", "运行锁目录不可用")

    @contextmanager
    def alloc_lock(self):
        if not self._usable_dir(self.state_dir):
            raise CtlError(errors.PRECONDITION, "状态目录", "状态目录不存在")
        with self.files.exclusive_lock(self.alloc_lock_path, blocking=True):
            yield

    @contextmanager
    def id_lock(self, ws_id):
        if ws_id not in config.IDS:
            _fail_check()
        self.ensure_run_dir()
        path = os.path.join(self.run_dir, ws_id + ".lock")
        try:
            with self.files.exclusive_lock(path, blocking=False):
                yield
        except OSError as exc:
            if isinstance(exc, BlockingIOError) or exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                raise CtlError(errors.BUSY, "编号锁", "该编号正在操作")
            raise


@contextmanager
def locked_work(store, ws_id, begin_state):
    """持有编号锁，进入 begin_state。步骤失败时把记录写成 failed，不继续。"""
    with store.id_lock(ws_id):
        store.set_state(ws_id, begin_state)
        try:
            yield
        except CtlError as exc:
            _mark_failed(store, ws_id, exc.step)
            raise
        except Exception:
            _mark_failed(store, ws_id, "内部错误")
            raise CtlError(errors.STEP_FAILED, "内部错误", "程序内部错误")


def _mark_failed(store, ws_id, step):
    if step not in STEPS:
        step = "内部错误"
    try:
        store.set_state(ws_id, "failed", failed_step=step)
    except CtlError:
        return
