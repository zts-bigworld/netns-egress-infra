"""Orca 配对链接（orca://pair?code=…）的校验（隔离评估 F-1，docs/评审记录/2026-11-12-隔离区信息泄露深度评估.md）。

为什么要校验：`link` 是从这一套单元的 journal 里取链接的，而工作区里的进程能往自己单元的 journal 写行
（journald 的写入套接字对所有人开放，journald 按发送者的 cgroup 归属日志）。取到的配对链接会被管理员粘贴进
他电脑上的 Orca 客户端。链接里的 `code` 是 base64url 编码的 JSON，其中 `endpoint` 是客户端要去连的地址，
还可以带 `relay`（HTTPS 地址）。如果不核对，工作区可以伪造一条指向外部地址的配对链接，客户端会**直接从管理员的电脑**
连出去，真实 IP 就暴露了。

合法的配对链接（orcad-server.js 的 kIr、BNa、_Vr 核对过）：
  orca://pair?code=<base64url(JSON)>，JSON 只有这些字段：
    v（必须是 2）、endpoint、deviceToken、publicKeyB64，可选 pairedDeviceId、scope（mobile 或 runtime）、
    relay、hostDescriptor（installationId 是 UUIDv4，可选 machineBinding 是 43 位 base64url）。
  工作区用 `--pairing-address 127.0.0.1` 启动，所以 endpoint 是 `ws://127.0.0.1:<本套端口>`（没有结尾的斜杠）。

这里的规则比服务端的模式更严：endpoint 必须正好是这一套自己的回环地址和端口；不允许 relay；
其余字符串里不许出现 `://`。不满足就当作没有配对链接（只给浏览器链接），不报错、不把内容写进任何地方。
api/src/ctl.js 和 web/src/rules.ts 里各有一份同样的规则（三层各自校验），改这里要同时改那两处，
三处共用同一组测试向量（见各自的测试）。
"""

import base64
import binascii
import json
import re

_URL = re.compile(r"^orca://pair\?code=([A-Za-z0-9_-]{1,1900})$")
_KNOWN = frozenset(("v", "endpoint", "deviceToken", "publicKeyB64", "pairedDeviceId", "scope", "relay", "hostDescriptor"))
_REQUIRED = ("v", "endpoint", "deviceToken", "publicKeyB64")
_OPAQUE = re.compile(r"^[\x21-\x7e]{1,1500}$")           # 令牌、公钥：可见 ASCII，没有空白
_DEVICE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_B64URL43 = re.compile(r"^[A-Za-z0-9_-]{43}$")
_MAX_BYTES = 1500


def _decode(code):
    try:
        raw = base64.urlsafe_b64decode(code + "=" * (-len(code) % 4))
    except (binascii.Error, ValueError):
        return None
    if len(raw) > _MAX_BYTES:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def _opaque(value):
    return type(value) is str and bool(_OPAQUE.match(value)) and "://" not in value


def _host_descriptor(value):
    if type(value) is not dict or not set(value) <= {"installationId", "machineBinding"}:
        return False
    if type(value.get("installationId")) is not str or not _UUID4.match(value["installationId"]):
        return False
    binding = value.get("machineBinding")
    return binding is None or (type(binding) is str and bool(_B64URL43.match(binding)))


def endpoint_for(port):
    """这一套合法的配对地址。"""
    return "ws://127.0.0.1:%d" % port


def valid(pairing, port):
    """pairing 是不是这一套（端口 port）的合法配对链接。"""
    if type(pairing) is not str or type(port) is not int:
        return False
    found = _URL.match(pairing)
    if not found:
        return False
    obj = _decode(found.group(1))
    if type(obj) is not dict or not set(obj) <= _KNOWN or any(key not in obj for key in _REQUIRED):
        return False
    if type(obj["v"]) is not int or obj["v"] != 2:
        return False
    if obj["endpoint"] != endpoint_for(port):
        return False
    if "relay" in obj:
        return False
    if not _opaque(obj["deviceToken"]) or not _opaque(obj["publicKeyB64"]):
        return False
    if "pairedDeviceId" in obj and (type(obj["pairedDeviceId"]) is not str or not _DEVICE_ID.match(obj["pairedDeviceId"])):
        return False
    if "scope" in obj and obj["scope"] not in ("mobile", "runtime"):
        return False
    if "hostDescriptor" in obj and not _host_descriptor(obj["hostDescriptor"]):
        return False
    return True
