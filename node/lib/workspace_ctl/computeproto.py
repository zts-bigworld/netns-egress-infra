"""本地算力站协议（设计 29）里隔离区和网关之间那一小段：Unix 套接字上的帧。

帧 = 4 字节大端长度 + 那么长的 JSON（UTF-8），单帧最大 1 MiB。和 Go 那份（project/compute/proto）逐字节一致，
两边都用 project/test-vectors/compute-proto.json 里的向量测。pc（隔离区里的命令）和 workspace-ctl compute status 都用它。
"""

import json
import socket
import struct

MAX_FRAME = 1 << 20


class ProtoError(Exception):
    pass


def encode(msg):
    """{"t": 类型, "id": 编号(可选), "body": 内容(可选)} → 帧的字节。"""
    if not isinstance(msg, dict) or not msg.get("t") or not isinstance(msg["t"], str):
        raise ProtoError("empty type")
    data = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_FRAME:
        raise ProtoError("frame too large")
    return struct.pack(">I", len(data)) + data


def decode_one(buf):
    """从字节串开头读一帧，返回 (消息, 用掉的字节数)。不够一帧返回 (None, 0)；不合法抛 ProtoError。"""
    if len(buf) < 4:
        return None, 0
    (n,) = struct.unpack(">I", buf[:4])
    if n == 0:
        raise ProtoError("empty frame")
    if n > MAX_FRAME:
        raise ProtoError("frame too large")
    if len(buf) < 4 + n:
        return None, 0
    try:
        msg = json.loads(buf[4:4 + n].decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ProtoError("bad json")
    if not isinstance(msg, dict) or not isinstance(msg.get("t"), str) or not msg["t"]:
        raise ProtoError("bad message")
    return msg, 4 + n


def _read_exact(sock, n):
    chunks = []
    while n:
        part = sock.recv(n)
        if not part:
            raise ProtoError("connection closed")
        chunks.append(part)
        n -= len(part)
    return b"".join(chunks)


def read_msg(sock):
    (n,) = struct.unpack(">I", _read_exact(sock, 4))
    if n == 0 or n > MAX_FRAME:
        raise ProtoError("bad length")
    try:
        msg = json.loads(_read_exact(sock, n).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ProtoError("bad json")
    if not isinstance(msg, dict) or not isinstance(msg.get("t"), str) or not msg["t"]:
        raise ProtoError("bad message")
    return msg


def request(path, msg, timeout=5.0):
    """连网关的套接字，发一个请求，等一个回复。连不上（算力站不在线时套接字不存在）抛 OSError。"""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
        s.sendall(encode(msg))
        return read_msg(s)
    finally:
        s.close()
