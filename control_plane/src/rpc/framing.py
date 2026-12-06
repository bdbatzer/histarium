"""Unix-socket plumbing shared by the control plane's local sockets: frames and peer credentials.

Every local socket between the control plane's containers (the operator's RPC socket, the proxy's runner
relay, the git worker's socket) authenticates its peer by uid, which the kernel reports for a Unix-socket
connection (``SO_PEERCRED`` on Linux; ``LOCAL_PEERCRED`` on macOS, for tests). The containers share no user
namespace, so the uid is the host uid each container runs as (``[uids]`` in the config). A socket file is
also protected by its directory and mode, but the uid check is what makes a planted socket or a swapped
symlink harmless: a client refuses a server of the wrong uid, a server refuses a client of the wrong uid.

Frames: a 4-byte big-endian length, then that many bytes (JSON). One request and one reply per connection.
"""

from __future__ import annotations

import asyncio
import socket
import struct
import sys

LENGTH = struct.Struct(">I")


class FrameError(RuntimeError):
    """A frame was missing, truncated or larger than allowed."""


def peer_uid(sock: socket.socket) -> int | None:
    """The uid of the process on the other end of a connected Unix socket (None if the platform cannot say)."""
    if hasattr(socket, "SO_PEERCRED"):
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        return int(uid)
    if sys.platform == "darwin":
        # struct xucred { u_int cr_version; uid_t cr_uid; short cr_ngroups; gid_t cr_groups[16]; }
        creds = sock.getsockopt(0, getattr(socket, "LOCAL_PEERCRED", 1), 4 + 4 + 2 + 2 + 16 * 4)
        return int(struct.unpack_from("I", creds, 4)[0])
    return None


def writer_peer_uid(writer: asyncio.StreamWriter) -> int | None:
    sock = writer.get_extra_info("socket")
    if sock is None:
        return None
    try:
        return peer_uid(sock)
    except OSError:
        return None


def encode_frame(data: bytes) -> bytes:
    return LENGTH.pack(len(data)) + data


async def read_frame(reader: asyncio.StreamReader, limit: int) -> bytes:
    try:
        head = await reader.readexactly(LENGTH.size)
    except asyncio.IncompleteReadError:
        raise FrameError("connection closed before a frame") from None
    (size,) = LENGTH.unpack(head)
    if size > limit:
        raise FrameError(f"frame of {size} bytes is over the {limit}-byte limit")
    try:
        return await reader.readexactly(size)
    except asyncio.IncompleteReadError:
        raise FrameError("truncated frame") from None
