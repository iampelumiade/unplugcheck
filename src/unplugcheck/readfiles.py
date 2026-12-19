"""Read files without blocking on a fifo, socket or device node.

A scan walks directories the operator points at, including model caches that
can contain unexpected file types. Opening a fifo blocks until another process
writes to it, and reading a device such as ``/dev/zero`` never reaches EOF.
Callers treat ``OSError`` as "unreadable" and continue.
"""

from __future__ import annotations

import errno
import os
import stat
from typing import BinaryIO


def open_regular(path: str | os.PathLike) -> BinaryIO:
    """Open ``path`` for reading if it is a regular file.

    ``O_NONBLOCK`` lets the open of a fifo return instead of waiting for a
    writer. The descriptor is closed again unless the file is regular.
    """
    fd = os.open(os.fspath(path), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", os.fspath(path))
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb")
