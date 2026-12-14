"""A cooperative host-wide experiment lock for local Linux filesystems."""

import errno
import fcntl
import os
from pathlib import Path
import stat
import threading


class LockError(RuntimeError):
    """A lock is busy, not held by this process, or misconfigured."""


class ExperimentLock:
    """All runners on the host must use the same persistent lock inode.

    Do not unlink the file, even when reclaiming state after a crash. The
    kernel releases the flock when its last open file description is closed.
    """

    def __init__(self, path):
        self.path = Path(path).absolute()
        self._fd = None
        self._owner = None

    def __enter__(self):
        if self._fd is not None:
            raise LockError("lock handle is not reentrant: {}".format(self.path))
        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise LockError("not a regular lock file: {}".format(self.path))
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EAGAIN):
                    raise
                raise LockError("experiment lock busy: {}".format(self.path)) from error
            self._check_inode(fd)
        except BaseException:
            os.close(fd)
            raise
        self._fd, self._owner = fd, (os.getpid(), threading.get_ident())
        return self

    def _check_inode(self, fd):
        try:
            same = os.path.samestat(os.fstat(fd), self.path.lstat())
        except FileNotFoundError as error:
            raise LockError("lock path was removed: {}".format(self.path)) from error
        if not same:
            raise LockError("lock path was replaced: {}".format(self.path))

    def assert_held(self):
        if self._fd is None or self._owner != (os.getpid(), threading.get_ident()):
            raise LockError("experiment lock not held by this coordinator: {}".format(self.path))
        self._check_inode(self._fd)

    def __exit__(self, *exc):
        fd, owner = self._fd, self._owner
        self._fd, self._owner = None, None
        try:
            if owner == (os.getpid(), threading.get_ident()):
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
