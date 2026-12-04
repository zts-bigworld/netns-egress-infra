"""每套工作区的 CPU 核数和内存：解析请求、范围检查、整机可分配量、已分配量、写进单元的数值。

内存不能超分（超了内核会杀进程），所以启动时要检查「运行中各套的内存之和 + 这一套 ≤ 整机可分配」；
CPU 限额是上限不是预留，可以重叠，只要求不超过整机核数。
请求（核数、内存）从标准输入的一行 JSON 来，这样 sudoers 里 allocate 的参数不用变；
这里是唯一的校验处：只认 cpus、memoryMB 两个键，整数，不认别的。
"""

import json
import re

from . import config, errors
from .errors import CtlError

MAX_REQUEST_BYTES = 512  # 通讯区多了 role、target、contact（设计 24），256 放不下长一点的主控名
STEP = "资源检查"
_RESERVE_RE = re.compile(r"^[ \t]*HOST_RESERVE_MB[ \t]*=[ \t]*(\d{1,5})[ \t]*$", re.ASCII | re.MULTILINE)
_RESERVE_LINE_RE = re.compile(r"^[ \t]*HOST_RESERVE_MB[ \t]*=", re.ASCII | re.MULTILINE)
# 持有内存的状态：正在启动、运行中、正在停止
HOLDING = ("starting", "running", "stopping")
RESERVE_MAX_MB = 65536


def _bad_request():
    raise CtlError(errors.USAGE, "参数校验", "资源参数不合法")


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def valid_contact(text):
    """主控名：1 到 32 个字，不能有控制字符、首尾空白、斜杠和反斜杠（它会写进通讯区的配置，也会显示在页面上）。
    也不能有括号（设计 27 D6-1：群的标题是「群名(人数)」，带括号的名字会和人数搅在一起）。只管创建时的请求，不管已经存着的记录。"""
    return (type(text) is str and 1 <= len(text) <= config.CONTACT_MAX_CHARS and text == text.strip()
            and not any(ord(ch) < 32 or ord(ch) == 127 or ch in "/\\" for ch in text)
            and not any(ch in config.NAME_BRACKETS for ch in text))


def parse_create(text):
    """创建时标准输入的内容 → {cpus, memoryMB, role, target, contact, user}。什么都没有就是默认值（工作区，用户名就是编号）。
    user 是自己指定的 Linux 用户名（只做写法检查；系统里有没有、别的套用没用由 allocate 判断）。
    不合法时不回显原文。target 只做格式检查，存不存在、是不是工作区由 allocate 在分配锁里判断。"""
    out = {"cpus": config.DEFAULT_CPUS, "memoryMB": config.DEFAULT_MEMORY_MB,
           "role": config.ROLE_WORK, "target": None, "contact": None, "user": None}
    if text is None or not text.strip():
        return out
    if len(text.encode("utf-8", "replace")) > MAX_REQUEST_BYTES:
        _bad_request()
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        _bad_request()
    if type(value) is not dict or not set(value) <= {"cpus", "memoryMB", "role", "target", "contact", "user"}:
        _bad_request()
    if "user" in value:
        user = value["user"]
        if (type(user) is not str or config.USER_NAME_RE.fullmatch(user) is None
                or config.USER_LIKE_ID_RE.fullmatch(user) is not None or user in config.RESERVED_USERS):
            _bad_request()
        out["user"] = user
    for key in ("cpus", "memoryMB"):
        if key in value:
            number = value[key]
            if type(number) is not int or number < 1 or number > 10 ** 9:
                _bad_request()
            out[key] = number
    role = value.get("role", config.ROLE_WORK)
    if role not in config.ROLES:
        _bad_request()
    out["role"] = role
    if role == config.ROLE_WORK:
        if "target" in value or "contact" in value:
            _bad_request()
        return out
    target = value.get("target")
    if type(target) is not str or target not in config.IDS:
        _bad_request()
    contact = value.get("contact", config.DEFAULT_CONTACT)
    if not valid_contact(contact):
        _bad_request()
    out["target"], out["contact"] = target, contact
    return out


def parse_request(text):
    """只要资源的老接口：标准输入的内容 → (cpus, memory_mb)。"""
    req = parse_create(text)
    return req["cpus"], req["memoryMB"]


def parse_set_request(text):
    """修改资源的请求：cpus 和 memoryMB 两个键都要有（不像创建时缺了就用默认值）。不合法时不回显原文。"""
    if text is None or not text.strip():
        _bad_request()
    if len(text.encode("utf-8", "replace")) > MAX_REQUEST_BYTES:
        _bad_request()
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        _bad_request()
    if type(value) is not dict or set(value) != {"cpus", "memoryMB"}:
        _bad_request()
    for number in (value["cpus"], value["memoryMB"]):
        if type(number) is not int or number < 1 or number > 10 ** 9:
            _bad_request()
    return value["cpus"], value["memoryMB"]


def host_cpus(files):
    count = files.cpu_count()
    if type(count) is not int or count < 1:
        raise CtlError(errors.PRECONDITION, STEP, "读不到整机的核数")
    return count


def mem_total_mb(files):
    for line in (files.read_text(config.MEMINFO) or "").splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) // 1024
    return None


def reserve_mb(files):
    """整机留给系统的内存。limits.conf 里写错了返回 None（调用方必须当作配置错误，不能当作没写）。"""
    text = files.read_text(config.LIMITS_FILE) or ""
    if not _RESERVE_LINE_RE.search(text):
        return config.HOST_RESERVE_MB
    found = _RESERVE_RE.findall(text)
    if len(found) != 1:
        return None
    value = int(found[0])
    return value if value <= RESERVE_MAX_MB else None


def allocatable_mb(files):
    total = mem_total_mb(files)
    if total is None:
        raise CtlError(errors.PRECONDITION, STEP, "读不到整机的内存")
    reserve = reserve_mb(files)
    if reserve is None:
        raise CtlError(errors.PRECONDITION, STEP, "保留内存配置无效")
    return max(0, total - reserve)


def validate(cpus, memory_mb, files):
    """创建时检查：核数不超过整机，内存在最小值和整机可分配量之间。"""
    cores = host_cpus(files)
    if type(cpus) is not int or cpus < 1 or cpus > cores:
        raise CtlError(errors.PRECONDITION, STEP, "核数要在 1 到整机核数之间")
    room = allocatable_mb(files)
    if type(memory_mb) is not int or memory_mb < config.MIN_MEMORY_MB or memory_mb > room:
        raise CtlError(errors.PRECONDITION, STEP, "内存要在最小值和整机可分配量之间")


def memory_of(rec):
    """一条记录的内存。老记录没有这个字段，按原来写死的默认值算。"""
    value = rec.get("memoryMB")
    return value if type(value) is int else config.DEFAULT_MEMORY_MB


def cpus_of(rec):
    value = rec.get("cpus")
    return value if type(value) is int else config.DEFAULT_CPUS


def committed_mb(records, exclude=None):
    """正持有内存的各套已经分配了多少（不含 exclude，免得把正要启动的这一套算两遍）。
    通讯区是共享型（设计 24），不占独占额度，不算在里面。"""
    return sum(
        memory_of(rec) for ws_id, rec in records.items()
        if ws_id != exclude and rec.get("state") in HOLDING and rec.get("role") != config.ROLE_COMM
    )


def mem_available_mb(files):
    for line in (files.read_text(config.MEMINFO) or "").splitlines():
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) // 1024
    return None


def comm_start_ok(files, memory_mb):
    """通讯区（共享型）能不能起：整机现在实际可用的内存，要比它的软上限多出 COMM_HEADROOM_MB。"""
    available = mem_available_mb(files)
    if available is None:
        raise CtlError(errors.PRECONDITION, STEP, "读不到整机的内存")
    high = int(unit_values(1, memory_mb)["MEMHIGH"].rstrip("M"))
    return available >= high + config.COMM_HEADROOM_MB


def unit_values(cpus, memory_mb):
    """写进 wsNN.service 的数值。软限是硬限的 5/6（原来 2560M 对 3G 就是这个比例）。"""
    high = memory_mb * 5 // 6
    if high >= memory_mb:
        high = memory_mb - 1
    return {
        "CPUQUOTA": "%d%%" % (cpus * 100),
        "MEMHIGH": "%dM" % high,
        "MEMMAX": "%dM" % memory_mb,
        # 文件通道（含 Mutagen 的代理程序）自己的内存上限：四分之一，至少 256M，不超过这一套的上限。同步吃满内存时只会杀它自己。
        "MEMFILES": "%dM" % min(memory_mb, max(256, memory_mb // 4)),
        "TASKSMAX": str(max(1024, cpus * 512)),
    }


def capacity(files, store=None):
    """给 host-status 和页面用的资源数。读不到的项是 None，不抛异常（host-status 是只读检查，不能因此失败）。"""
    cores = files.cpu_count()
    cores = cores if type(cores) is int and cores >= 1 else None
    total = mem_total_mb(files)
    reserve = reserve_mb(files)
    allocatable = None if total is None or reserve is None else max(0, total - reserve)
    committed = None
    if store is not None:
        try:
            committed = committed_mb(store.records())
        except CtlError:
            committed = None
    return {
        "cpuCores": cores,
        "memTotalMB": total,
        "memReserveMB": reserve,
        "memAllocatableMB": allocatable,
        "memCommittedMB": committed,
        "defaultCpus": config.DEFAULT_CPUS,
        "defaultMemoryMB": config.DEFAULT_MEMORY_MB,
        "minMemoryMB": config.MIN_MEMORY_MB,
    }
