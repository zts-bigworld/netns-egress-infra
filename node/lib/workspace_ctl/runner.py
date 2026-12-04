"""执行外部命令、读写系统文件的唯一入口。测试时整体替换成假实现。

写文件、建目录、加锁都在这里，打开时带 O_NOFOLLOW，不跟随符号链接。
"""

import errno
import fcntl
import grp
import os
import secrets
import stat
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass

from . import config


@dataclass(frozen=True)
class Result:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self):
        return self.returncode == 0


class Runner:
    def run(self, argv, timeout=30):
        if not isinstance(argv, (list, tuple)) or not argv:
            raise ValueError("argv 必须是非空列表")
        if not all(isinstance(a, str) for a in argv):
            raise ValueError("argv 的每一项都必须是字符串")
        if not argv[0].startswith("/"):
            # 只用绝对路径，不依赖 PATH 查找。
            raise ValueError("命令必须是绝对路径")
        try:
            proc = subprocess.run(
                list(argv),
                shell=False,
                env=dict(config.CHILD_ENV),
                cwd="/",
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return Result(124, "", "")
        except OSError:
            return Result(127, "", "")
        return Result(proc.returncode, proc.stdout, proc.stderr)


class UnmanagedFile(Exception):
    """目标是符号链接，或已存在且不是本系统生成的文件。调用方不得覆盖。"""


def _nofollow_dir(path):
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


class Files:
    MAX_READ = 1 << 20

    def read_text(self, path):
        """文件不存在或读不了时返回 None。最多读 1 MiB。"""
        try:
            with open(path, "rb") as f:
                return f.read(self.MAX_READ).decode("utf-8", errors="replace")
        except OSError:
            return None

    def exists(self, path):
        return os.path.exists(path)

    def is_executable_file(self, path):
        return os.path.isfile(path) and os.access(path, os.X_OK)

    def listdir(self, path):
        try:
            return sorted(os.listdir(path))
        except OSError:
            return []

    def is_regular_file(self, path):
        # 扫描配置时不跟随符号链接，避免读到别处的文件。
        return os.path.isfile(path) and not os.path.islink(path)

    def machine(self):
        return os.uname().machine

    def cpu_count(self):
        return os.cpu_count() or 0

    def read_nofollow(self, path):
        """按 O_NOFOLLOW 读文件。不存在返回 None；符号链接或目录不可用时抛 OSError。"""
        directory, name = os.path.split(path)
        if not directory or name in ("", ".", "..") or "/" in name:
            raise OSError(errno.EINVAL, "bad path")
        dirfd = _nofollow_dir(directory)
        try:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
            except FileNotFoundError:
                return None
            try:
                chunks = []
                total = 0
                while total < self.MAX_READ:
                    blob = os.read(fd, min(65536, self.MAX_READ - total))
                    if not blob:
                        break
                    chunks.append(blob)
                    total += len(blob)
                return b"".join(chunks)
            finally:
                os.close(fd)
        finally:
            os.close(dirfd)

    def read_owned(self, path, uid, limit):
        """读一个由没有特权的账号写的文件（root 把它当不可信输入）：不跟随符号链接，必须是普通文件、属主是 uid，
        最多读 limit 字节，超过就当读不了。不存在返回 None；其它情况（链接、目录、属主不对、太大）抛 OSError。"""
        directory, name = os.path.split(path)
        if not directory or name in ("", ".", "..") or "/" in name:
            raise OSError(errno.EINVAL, "bad path")
        try:
            dirfd = _nofollow_dir(directory)
        except FileNotFoundError:
            return None
        try:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dirfd)
            except FileNotFoundError:
                return None
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_size > limit:
                    raise OSError(errno.EPERM, "untrusted file")
                blob = os.read(fd, limit + 1)
                if len(blob) > limit:
                    raise OSError(errno.EFBIG, "too large")
                return blob
            finally:
                os.close(fd)
        finally:
            os.close(dirfd)

    def write_owned(self, path, text, mode, uid, gid):
        """在没有特权的账号自己的目录里写一个给它读的文件：原子替换、不跟随链接，属主交给 uid:gid。"""
        directory, name = os.path.split(path)
        self.write_atomic(directory, name, text.encode("utf-8"), mode, owner=(uid, gid))

    def write_atomic(self, directory, name, data, mode, group=None, tmp_name=None, owner=None):
        """同目录临时文件、fsync、rename。目标若是符号链接则拒绝，不跟随。owner=(uid, gid) 时把文件交给那个账号。"""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data 必须是 bytes")
        if name in ("", ".", "..") or "/" in name:
            raise OSError(errno.EINVAL, "bad name")
        tmp = tmp_name or (".%s.%d.%s.tmp" % (name, os.getpid(), secrets.token_hex(4)))
        if tmp in ("", ".", "..", name) or "/" in tmp or not tmp.startswith("."):
            raise OSError(errno.EINVAL, "bad tmp")
        dirfd = _nofollow_dir(directory)
        fd = None
        try:
            try:
                st = os.lstat(name, dir_fd=dirfd)
            except FileNotFoundError:
                st = None
            if st is not None and stat.S_ISLNK(st.st_mode):
                raise OSError(errno.ELOOP, "symlink")
            fd = os.open(
                tmp,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=dirfd,
            )
            view = bytes(data)
            offset = 0
            while offset < len(view):
                wrote = os.write(fd, view[offset:])
                if wrote <= 0:
                    raise OSError(errno.EIO, "short write")
                offset += wrote
            os.fchmod(fd, mode)
            if group and os.geteuid() == 0:
                os.fchown(fd, 0, grp.getgrnam(group).gr_gid)
            if owner is not None and os.geteuid() == 0:
                os.fchown(fd, owner[0], owner[1])
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.rename(tmp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
            os.fsync(dirfd)
        except BaseException:
            if fd is not None:
                os.close(fd)
            try:
                os.unlink(tmp, dir_fd=dirfd)
            except OSError:
                pass
            raise
        finally:
            os.close(dirfd)

    def write_managed(self, path, text, mode):
        """只在文件不存在，或前 5 行含 managed-by 标记时写入。符号链接直接拒绝。"""
        directory, name = os.path.split(path)
        try:
            existing = self.read_nofollow(path)
        except OSError as exc:
            raise UnmanagedFile(path) from exc
        if existing is not None and not _has_marker(existing):
            raise UnmanagedFile(path)
        self.write_atomic(directory, name, text.encode("utf-8"), mode)

    def write_plain(self, path, text, mode):
        """写一个不带标记的文件（内容格式由使用者规定，比如 /etc/machine-id）。
        只用在本系统自己的 root 专用目录里；符号链接拒绝，原子替换。"""
        directory, name = os.path.split(path)
        self.write_atomic(directory, name, text.encode("utf-8"), mode)

    def remove_plain(self, path):
        """删一个文件，不跟随符号链接（链接本身被删，不碰它指向的）。本来就没有（含目录不存在）不算失败。"""
        directory, name = os.path.split(path)
        if not directory or name in ("", ".", "..") or "/" in name:
            raise OSError(errno.EINVAL, "bad path")
        try:
            dirfd = _nofollow_dir(directory)
        except FileNotFoundError:
            return
        try:
            try:
                os.unlink(name, dir_fd=dirfd)
            except FileNotFoundError:
                pass
        finally:
            os.close(dirfd)

    def is_managed(self, path):
        """是带标记的普通文件才返回 True。符号链接、不存在、读不了都返回 False。"""
        try:
            blob = self.read_nofollow(path)
        except OSError:
            return False
        return blob is not None and _has_marker(blob)

    def remove_managed(self, path):
        """只删除带标记的普通文件。没有这个文件不算失败。符号链接和其他文件拒绝。"""
        directory, name = os.path.split(path)
        try:
            existing = self.read_nofollow(path)
        except FileNotFoundError:
            return  # 连目录都不存在（例如从没配过代理出口，/etc/workspace-mgr/egress 就没建过）：没有东西可删，不是冲突
        except OSError as exc:
            raise UnmanagedFile(path) from exc
        if existing is None:
            return
        if not _has_marker(existing):
            raise UnmanagedFile(path)
        dirfd = _nofollow_dir(directory)
        try:
            os.unlink(name, dir_fd=dirfd)
        finally:
            os.close(dirfd)

    def ensure_dir(self, path, mode):
        """目录必须是真实目录。已存在则收紧权限；是符号链接则拒绝。"""
        if os.path.islink(path):
            raise OSError(errno.ELOOP, "symlink")
        if not os.path.isdir(path):
            parent, name = os.path.split(path)
            dirfd = _nofollow_dir(parent)
            try:
                os.mkdir(name, mode, dir_fd=dirfd)
            finally:
                os.close(dirfd)
        self.chmod_dir_nofollow(path, mode)

    def chmod_dir_nofollow(self, path, mode, chown_root=True):
        """收紧权限。chown_root=True（默认）时还把属主改成 root:root，用于本系统自己的目录。

        工作区用户的家目录必须传 chown_root=False：属主是 wsNN，改成 root 它就写不了自己的家目录。
        """
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fchmod(fd, mode)
            if chown_root and os.geteuid() == 0:
                os.fchown(fd, 0, 0)
        finally:
            os.close(fd)

    def is_dir_nofollow(self, path):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return False
        os.close(fd)
        return True

    def dir_owner(self, path):
        """目录属主的 uid。不是真实目录（含符号链接）时返回 None。"""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return None
        try:
            return os.fstat(fd).st_uid
        finally:
            os.close(fd)

    def file_owner(self, path):
        """普通文件属主的 uid。不存在、不是普通文件（含符号链接）时返回 None。"""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            return st.st_uid if stat.S_ISREG(st.st_mode) else None
        finally:
            os.close(fd)

    def remove_dir(self, path):
        if os.path.islink(path):
            raise OSError(errno.ELOOP, "symlink")
        os.rmdir(path)

    @contextmanager
    def exclusive_lock(self, path, blocking=True):
        """flock 排他锁。锁文件用 O_NOFOLLOW 打开，非阻塞拿不到时抛 BlockingIOError。"""
        directory, name = os.path.split(path)
        if name in ("", ".", "..") or "/" in name:
            raise OSError(errno.EINVAL, "bad lock")
        dirfd = _nofollow_dir(directory)
        fd = None
        try:
            fd = os.open(
                name,
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=dirfd,
            )
            op = fcntl.LOCK_EX
            if not blocking:
                op |= fcntl.LOCK_NB
            try:
                fcntl.flock(fd, op)
            except OSError:
                os.close(fd)
                fd = None
                raise
            os.fchmod(fd, 0o600)
            yield
        finally:
            if fd is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(fd)
            os.close(dirfd)


def _has_marker(blob):
    text = blob.decode("utf-8", "replace")
    return any(line.strip() == config.MANAGED_MARKER for line in text.splitlines()[:5])
