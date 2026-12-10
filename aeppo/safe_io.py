"""Reading files without leaving a folder through a symbolic link or waiting on a special file.

A scanned folder can contain a symbolic link to ``~/.ssh/id_rsa``, and a compromised machine can
put a FIFO where a credential file was: opening a FIFO for reading waits for a writer forever.
"""
import errno
import os
import stat


def real(path):
    """The path with every symbolic link followed, or None when that fails (a loop, for instance)."""
    try:
        return os.path.realpath(str(path))
    except (OSError, RuntimeError, ValueError):
        return None


def inside(path, root, root_real=None):
    """True when ``path``, after following symbolic links, is ``root`` or inside it."""
    base = root_real or real(root)
    target = real(path)
    if base is None or target is None:
        return False
    return target == base or target.startswith(base.rstrip(os.sep) + os.sep)


def read_bytes(path, limit):
    """Up to ``limit`` bytes of a regular file. OSError for a FIFO, device, directory or socket.

    The file is opened with O_NONBLOCK, so a FIFO is never waited on, and checked on the open
    descriptor, so it cannot be swapped between the check and the read.
    """
    descriptor = os.open(str(path), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        chunks, remaining = [], limit
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def read_text(path, limit):
    return read_bytes(path, limit).decode("utf-8", "replace")
