"""
server.py — Async relay server for the secure E2E chat application.

Architecture: "Dumb relay" — the server is completely blind to payload
contents. All E2E cryptographic operations happen exclusively on the
clients. The server only understands two control commands that arrive as
properly framed messages:

  - CREATE       → allocate a room, reply CREATED <code>
  - JOIN <code>  → attach second client, reply JOINED / ERROR: ...

Every single message — control or data — uses the same wire framing:
  [4-byte big-endian uint32 = N] [N bytes of payload]

Key fix for "readexactly() called while another coroutine already waiting":
  The old code used a `disconnect_task = create_task(read_msg(reader))`
  inside the creator's wait loop. Even after cancellation, the underlying
  `readexactly()` is NOT immediately released from the StreamReader, so
  when the relay loop then also called `read_msg(reader)`, asyncio raised
  RuntimeError. Fix: never schedule a background read on a reader that will
  later be read by the relay loop. Instead, only race `join_event` vs
  `timeout`. The relay loop itself naturally detects disconnection when
  `read_msg` returns b''.
"""

import asyncio
import secrets
import string
import struct
import sys

# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────
HOST              = "127.0.0.1"
PORT              = 8888
MAX_MSG_SIZE      = 65_536   # 64 KB hard limit per frame
ROOM_TIMEOUT_SECS = 300      # 5 minutes to wait for a joiner

# Active rooms: room_code → Room
rooms: dict = {}


# ─────────────────────────────────────────────────────────────────────────────
# Room
# ─────────────────────────────────────────────────────────────────────────────
class Room:
    """
    Tracks the two participants of a chat room.
    The server never inspects the payload — it only stores writer handles
    so it can route bytes from one side to the other.
    """
    def __init__(
        self,
        code: str,
        creator_writer: asyncio.StreamWriter,
    ) -> None:
        self.code           = code
        self.creator_writer = creator_writer
        self.joiner_writer: asyncio.StreamWriter | None = None
        # Set by the joiner's handler to unblock the creator's wait loop
        self.joiner_joined  = asyncio.Event()


# ─────────────────────────────────────────────────────────────────────────────
# Framing helpers — identical contract in server and client
# ─────────────────────────────────────────────────────────────────────────────
async def read_msg(reader: asyncio.StreamReader) -> bytes:
    """
    Read one length-prefixed frame.

    Wire format:
        [ 4-byte big-endian uint32 = N ] [ N bytes payload ]

    Returns b'' on EOF, reset, or oversized frame.
    Callers treat b'' as "connection lost / drop this side".
    """
    try:
        header = await reader.readexactly(4)
    except (asyncio.IncompleteReadError, ConnectionResetError, OSError):
        return b''

    (length,) = struct.unpack('!I', header)

    if length == 0:
        return b''

    if length > MAX_MSG_SIZE:
        print(f"[!] FRAME ERROR: declared length {length} > MAX_MSG_SIZE "
              f"({MAX_MSG_SIZE}). Closing connection.")
        return b''

    try:
        return await reader.readexactly(length)
    except (asyncio.IncompleteReadError, ConnectionResetError, OSError):
        return b''


async def write_msg(writer: asyncio.StreamWriter, data: bytes) -> None:
    """Write one length-prefixed frame. Silently absorbs a dead socket."""
    try:
        writer.write(struct.pack('!I', len(data)) + data)
        await writer.drain()
    except (ConnectionResetError, BrokenPipeError, OSError):
        pass


async def read_str(reader: asyncio.StreamReader) -> str:
    """Read one framed message and decode as UTF-8.  Returns '' on error."""
    raw = await read_msg(reader)
    if not raw:
        return ''
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        print(f"[!] DECODE ERROR: {exc}")
        return ''


async def write_str(writer: asyncio.StreamWriter, text: str) -> None:
    """UTF-8 encode and send as one framed message."""
    await write_msg(writer, text.encode('utf-8'))


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────
def generate_room_code() -> str:
    """Return a collision-free 6-character alphanumeric room code."""
    alphabet = string.ascii_uppercase + string.digits
    while True:
        code = ''.join(secrets.choice(alphabet) for _ in range(6))
        if code not in rooms:
            return code


async def close_writer(writer: asyncio.StreamWriter) -> None:
    """Best-effort writer close."""
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass


# ─────────────────────────────────────────────────────────────────────────────
# Per-connection handler
# ─────────────────────────────────────────────────────────────────────────────
async def handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    """
    Lifecycle of a single client connection:

    Phase 1 — Command    : receive exactly one control frame (CREATE / JOIN).
    Phase 2 — Pairing    : creator waits for a joiner; joiner attaches.
    Phase 3 — Relay      : one-directional pump per client; each client's
                           handler pumps that client's reader → the other
                           client's writer.  Two handlers run concurrently,
                           each owning exactly one StreamReader exclusively.
    Phase 4 — Cleanup    : remove room entry, notify remaining peer.

    *** Critical design rule ***
    Each StreamReader is owned by exactly ONE coroutine at a time.
    We never schedule a background read_msg() task on a reader that will
    later be used by the relay loop — that would cause:
        RuntimeError: readexactly() called while another coroutine is
                      already waiting for incoming data
    Instead we race only asyncio.Event.wait() and asyncio.sleep() in the
    creator's pairing phase, which never touch the reader.
    """
    addr    = writer.get_extra_info('peername')
    role    = None   # 'creator' | 'joiner'
    room    = None
    room_code = None
    admitted  = False

    print(f"[+] Connection from {addr}")

    try:
        # ── Phase 1: read the single control command ──────────────────────
        raw_cmd = await read_str(reader)

        if not raw_cmd:
            print(f"[!] {addr}: Closed before sending a command.")
            return

        parts   = raw_cmd.strip().split(None, 1)   # split at most once
        command = parts[0].upper()
        print(f"[>] {addr}: command='{command}'")

        # ── CREATE ────────────────────────────────────────────────────────
        if command == 'CREATE':
            role      = 'creator'
            room_code = generate_room_code()
            room      = Room(room_code, writer)
            rooms[room_code] = room
            admitted  = True

            print(f"[*] Room {room_code} created by {addr}.")
            await write_str(writer, f"CREATED {room_code}")
            print(f"[*] Room {room_code}: waiting up to {ROOM_TIMEOUT_SECS}s "
                  f"for a joiner.")

            # ── Pairing wait ──────────────────────────────────────────────
            # We race ONLY the join event and a timeout sleep.
            # We do NOT launch a read_msg() task here — that would
            # conflict with the relay loop that follows.
            join_task    = asyncio.create_task(room.joiner_joined.wait())
            timeout_task = asyncio.create_task(asyncio.sleep(ROOM_TIMEOUT_SECS))

            done, pending = await asyncio.wait(
                [join_task, timeout_task],
                return_when=asyncio.FIRST_COMPLETED,
            )
            for t in pending:
                t.cancel()
                try:
                    await t
                except asyncio.CancelledError:
                    pass

            if timeout_task in done:
                print(f"[*] Room {room_code}: timed out. No joiner arrived.")
                await write_str(
                    writer,
                    f"ERROR: Room timed out — no peer joined within "
                    f"{ROOM_TIMEOUT_SECS // 60} minutes.",
                )
                return

            # join_task won — joiner is now attached
            print(f"[*] Room {room_code}: joiner connected. Starting relay.")
            await write_str(writer, "READY")

            # ── Phase 3 (creator side): pump creator→joiner ───────────────
            # At this point the reader is exclusively ours.
            joiner_w = room.joiner_writer
            while True:
                data = await read_msg(reader)
                if not data:
                    print(f"[*] Room {room_code}: creator {addr} disconnected.")
                    break
                if joiner_w:
                    await write_msg(joiner_w, data)

        # ── JOIN ──────────────────────────────────────────────────────────
        elif command == 'JOIN':
            role = 'joiner'

            if len(parts) < 2 or not parts[1].strip():
                msg = "ERROR: JOIN command is missing the room code."
                print(f"[!] {addr}: {msg}")
                await write_str(writer, msg)
                return

            room_code = parts[1].strip().upper()

            if room_code not in rooms:
                msg = (f"ERROR: Room '{room_code}' not found. "
                       f"It may have expired or never existed.")
                print(f"[!] {addr}: {msg}")
                await write_str(writer, msg)
                return

            room = rooms[room_code]

            if room.joiner_writer is not None:
                msg = f"ERROR: Room '{room_code}' is already full."
                print(f"[!] {addr}: {msg}")
                await write_str(writer, msg)
                return

            # Attach joiner and unblock the creator's wait loop
            room.joiner_writer = writer
            room.joiner_joined.set()
            admitted = True

            print(f"[*] Room {room_code}: joiner {addr} connected.")
            await write_str(writer, "JOINED")

            # ── Phase 3 (joiner side): pump joiner→creator ────────────────
            creator_w = room.creator_writer
            while True:
                data = await read_msg(reader)
                if not data:
                    print(f"[*] Room {room_code}: joiner {addr} disconnected.")
                    break
                if creator_w:
                    await write_msg(creator_w, data)

        # ── Unknown command ───────────────────────────────────────────────
        else:
            msg = (f"ERROR: Unknown command '{command}'. "
                   f"Expected CREATE or JOIN <code>.")
            print(f"[!] {addr}: {msg}")
            await write_str(writer, msg)

    except ConnectionResetError:
        print(f"[*] {addr}: Connection reset (role={role}).")
    except asyncio.CancelledError:
        raise   # let the server framework handle this
    except Exception as exc:
        print(f"[!] {addr}: Unhandled exception (role={role}): {exc!r}")

    finally:
        # ── Phase 4: cleanup ──────────────────────────────────────────────
        print(f"[*] Closing connection from {addr}.")
        await close_writer(writer)

        if admitted and room_code and room_code in rooms:
            removed = rooms.pop(room_code, None)
            if removed:
                print(f"[*] Room {room_code} removed from registry.")
                # Notify the surviving peer so they exit cleanly
                survivor = (
                    removed.joiner_writer
                    if role == 'creator'
                    else removed.creator_writer
                )
                if survivor:
                    await write_str(survivor, "ERROR: Your peer has disconnected.")
                    await close_writer(survivor)


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────
async def main() -> None:
    server = await asyncio.start_server(handle_client, HOST, PORT)
    host, port = server.sockets[0].getsockname()
    print(f"[*] Relay server listening on {host}:{port}")
    print(f"[*] MAX_MSG_SIZE={MAX_MSG_SIZE} B | Room timeout={ROOM_TIMEOUT_SECS}s")
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] Server shutting down.")
        sys.exit(0)
