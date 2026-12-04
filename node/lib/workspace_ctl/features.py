"""装机时选的功能（设计 28）：这台服务器能不能建通讯区，通讯区里开不开私聊、群聊。

安装面板（或 setup.sh --comm）写进 limits.conf 的一行 COMM=…：
- 没有这一行：都能用。升级上来的服务器、以前装的都是这样，和以前一样；
- COMM=off：不能建通讯区，已有的也不能启动（setup.sh 在还有通讯区时不肯写 off）；
- COMM=private、COMM=group、COMM=private,group：能建通讯区，里面只开写了的几样。
写得不对（别的词、重复、空着、写了两行）一律当作 off：宁可用不了，也不悄悄全开。这时 valid 是 false，整机状态里看得到。

谁看它：allocate（不能建通讯区）、start（通讯区不能启动）、set-contacts（没开的那一样名单不能改）、
控制目录里给微信桥的 contacts.json（没开的那一样不给微信桥，并写明 private / group 是 false，微信桥不会退回老办法）。
"""

import re

from . import config

COMM_LINE_RE = re.compile(r"^[ \t]*COMM[ \t]*=([^\n]*)$", re.ASCII | re.MULTILINE)
PARTS = ("private", "group")
OFF = "off"

ALL = {"comm": True, "private": True, "group": True, "valid": True}
NONE = {"comm": False, "private": False, "group": False, "valid": True}


def parse(text):
    """limits.conf 的全文 → {"comm", "private", "group", "valid"}（都是真假）。"""
    found = COMM_LINE_RE.findall(text or "")
    if not found:
        return dict(ALL)
    if len(found) != 1:
        return dict(NONE, valid=False)
    value = found[0].strip()
    if value == OFF:
        return dict(NONE)
    parts = [p.strip() for p in value.split(",")]
    if not value or any(p not in PARTS for p in parts) or len(set(parts)) != len(parts):
        return dict(NONE, valid=False)
    return {"comm": True, "private": "private" in parts, "group": "group" in parts, "valid": True}


def read(files):
    return parse(files.read_text(config.LIMITS_FILE) or "")


def value_of(feats):
    """反过来：写进 limits.conf 的那个值（off、private、group、private,group）。"""
    if not feats.get("comm"):
        return OFF
    parts = [p for p in PARTS if feats.get(p)]
    return ",".join(parts) if parts else OFF


def describe(feats):
    """给人看的一句话（错误信息里用）。"""
    if not feats.get("valid"):
        return "limits.conf 里的 COMM 写得不对，通讯区先按没装处理"
    if not feats.get("comm"):
        return "这台服务器安装时没有选通讯区"
    names = [n for n, on in (("私聊", feats.get("private")), ("群聊", feats.get("group"))) if on]
    return "通讯区里装了" + "、".join(names)


# ---------------------------------------------------------------- 本地算力站（设计 29）

COMPUTE_LINE_RE = re.compile(r"^[ \t]*COMPUTE[ \t]*=([^\n]*)$", re.ASCII | re.MULTILINE)
COMPUTE_TIERS = ("task", "script", "native")  # ① 固定任务、② 受控程序、③ 原生运行（按这个顺序）
COMPUTE_OFF = {"enabled": False, "tiers": [], "valid": True}


def parse_compute(text):
    """limits.conf 的全文 → {"enabled", "tiers", "valid"}。

    和 COMM 相反：**没有这一行就是不带**（默认 off，升级上来的服务器什么都不变）。
    COMPUTE=off：不带；COMPUTE=task、task,script、task,native、task,script,native：带，最多开到写了的几档。
    带的话 ① 必选：只写 script 或 native 不写 task 不合法。写得不对（别的词、重复、空着、没有 task、写了两行）
    一律当作不带，valid 是 false，整机状态里看得到：宁可用不了，也不悄悄开。
    """
    found = COMPUTE_LINE_RE.findall(text or "")
    if not found:
        return dict(COMPUTE_OFF, tiers=[])
    bad = dict(COMPUTE_OFF, tiers=[], valid=False)
    if len(found) != 1:
        return bad
    value = found[0].strip()
    if value == OFF:
        return dict(COMPUTE_OFF, tiers=[])
    parts = [p.strip() for p in value.split(",")]
    if not value or any(p not in COMPUTE_TIERS for p in parts) or len(set(parts)) != len(parts) or "task" not in parts:
        return bad
    return {"enabled": True, "tiers": [t for t in COMPUTE_TIERS if t in parts], "valid": True}


def read_compute(files):
    return parse_compute(files.read_text(config.LIMITS_FILE) or "")


def compute_value_of(feats):
    """反过来：写进 limits.conf 的那个值。"""
    if not feats.get("enabled"):
        return OFF
    return ",".join(t for t in COMPUTE_TIERS if t in feats.get("tiers", ()))


def describe_compute(feats):
    if not feats.get("valid"):
        return "limits.conf 里的 COMPUTE 写得不对，本地算力站先按没装处理"
    if not feats.get("enabled"):
        return "这台服务器安装时没有选本地算力站"
    names = {"task": "固定任务", "script": "受控程序", "native": "原生运行"}
    return "本地算力站最多开到：" + "、".join(names[t] for t in feats["tiers"])


__all__ = ["parse", "read", "value_of", "describe", "ALL", "NONE", "PARTS", "OFF",
           "parse_compute", "read_compute", "compute_value_of", "describe_compute", "COMPUTE_TIERS"]
