"""
client.py — Secure E2E chat client.

Encryption stack
────────────────
  X25519 ephemeral key exchange  (key agreement)
  HKDF-SHA256 (32 bytes)         (key derivation)
  AES-256-GCM                    (authenticated encryption)

UI
──
  Plain console using `rich` for colour and formatting.
  Input is read via asyncio.to_thread(sys.stdin.readline) so the event
  loop stays unblocked and incoming messages can be printed at any time.
  No curses — no terminal-size crashes.

Wire protocol (identical to server.py)
───────────────────────────────────────
  Every frame: [ 4-byte big-endian uint32 = N ] [ N bytes payload ]
  Nothing is sent raw / unframed — including the very first control command.
"""

import asyncio
import os
import struct
import sys
from datetime import datetime

try:
    from rich.console import Console
    from rich.panel   import Panel
    from rich.text    import Text
    from rich.rule    import Rule
    from rich         import print as rprint
except ImportError:
    print("[!] The 'rich' package is required.")
    print("[!] Install it with:  pip install rich")
    sys.exit(1)

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives         import hashes, serialization
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    print("[!] The 'cryptography' package is required.")
    print("[!] Install it with:  pip install cryptography")
    sys.exit(1)

# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────
HOST         = "127.0.0.1"
PORT         = 8888
MAX_MSG_SIZE = 65_536

console = Console()

# Shared flag: set by receive_messages when the peer disconnects so the
# send loop can exit gracefully instead of blocking forever on stdin.
_peer_gone = asyncio.Event()


# ─────────────────────────────────────────────────────────────────────────────
# Framing helpers  (byte-for-byte identical contract to server.py)
# ─────────────────────────────────────────────────────────────────────────────
async def read_msg(reader: asyncio.StreamReader) -> bytes:
    """Read one length-prefixed frame.  Returns b'' on any error / EOF."""
    try:
        header = await reader.readexactly(4)
    except (asyncio.IncompleteReadError, ConnectionResetError, OSError):
        return b''

    (length,) = struct.unpack('!I', header)
    if length == 0 or length > MAX_MSG_SIZE:
        return b''

    try:
        return await reader.readexactly(length)
    except (asyncio.IncompleteReadError, ConnectionResetError, OSError):
        return b''


async def write_msg(writer: asyncio.StreamWriter, data: bytes) -> None:
    """Write one length-prefixed frame.  Silently absorbs a dead socket."""
    try:
        writer.write(struct.pack('!I', len(data)) + data)
        await writer.drain()
    except (ConnectionResetError, BrokenPipeError, OSError):
        pass


async def read_str(reader: asyncio.StreamReader) -> str:
    """Read one framed message and decode as UTF-8.  Returns '' on error."""
    raw = await read_msg(reader)
    return raw.decode('utf-8') if raw else ''


async def write_str(writer: asyncio.StreamWriter, text: str) -> None:
    """UTF-8 encode and write as one framed message."""
    await write_msg(writer, text.encode('utf-8'))


# ─────────────────────────────────────────────────────────────────────────────
# UI helpers
# ─────────────────────────────────────────────────────────────────────────────
def ts() -> str:
    """HH:MM:SS timestamp for messages."""
    return datetime.now().strftime('%H:%M:%S')


def print_banner() -> None:
    console.print()
    console.print(Panel(
        "[bold cyan]Secure E2E Chat Application[/bold cyan]\n"
        "[dim]X25519 · HKDF-SHA256 · AES-256-GCM[/dim]",
        border_style="cyan",
        expand=False,
    ))
    console.print()


def print_info(msg: str) -> None:
    console.print(f"[dim]{ts()}[/dim]  [bold blue]•[/bold blue] {msg}")


def print_success(msg: str) -> None:
    console.print(f"[dim]{ts()}[/dim]  [bold green]✔[/bold green] {msg}")


def print_error(msg: str) -> None:
    console.print(f"[dim]{ts()}[/dim]  [bold red]✖[/bold red] {msg}")


def print_warning(msg: str) -> None:
    console.print(f"[dim]{ts()}[/dim]  [bold yellow]⚠[/bold yellow] {msg}")


def print_incoming(text: str) -> None:
    console.print(f"[dim]{ts()}[/dim]  [bold magenta]Peer ❯[/bold magenta] {text}")


def print_outgoing(text: str) -> None:
    # Already echoed inline before sending; nothing needed here.
    pass


def print_hex(label: str, data: bytes) -> None:
    console.print(f"[dim]{ts()}  {label}: {data.hex()[:64]}…[/dim]")


# ─────────────────────────────────────────────────────────────────────────────
# X25519 + HKDF handshake
# ─────────────────────────────────────────────────────────────────────────────
async def perform_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    is_creator: bool,
) -> bytes:
    """
    Execute the Diffie-Hellman key exchange.

    Sequential order (creator first) avoids a deadlock where both sides
    are simultaneously waiting to read before writing.

    Returns the 32-byte derived AES key.
    """
    print_info("Generating X25519 ephemeral key pair…")
    private_key = X25519PrivateKey.generate()
    pub_bytes   = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )  # always 32 bytes

    if is_creator:
        await write_msg(writer, pub_bytes)
        print_info("Public key sent. Waiting for peer's public key…")
        peer_pub_bytes = await read_msg(reader)
    else:
        print_info("Waiting for peer's public key…")
        peer_pub_bytes = await read_msg(reader)
        await write_msg(writer, pub_bytes)

    if not peer_pub_bytes:
        raise ConnectionError("Peer disconnected during handshake.")

    if len(peer_pub_bytes) != 32:
        raise ValueError(
            f"Expected 32-byte X25519 public key, "
            f"got {len(peer_pub_bytes)} bytes: {peer_pub_bytes.hex()!r}"
        )

    # DH exchange
    shared_secret = private_key.exchange(
        X25519PublicKey.from_public_bytes(peer_pub_bytes)
    )

    # Key derivation
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'handshake-relay-key',
    ).derive(shared_secret)

    return derived_key


# ─────────────────────────────────────────────────────────────────────────────
# Encrypted chat I/O
# ─────────────────────────────────────────────────────────────────────────────
async def receive_messages(
    reader: asyncio.StreamReader,
    aesgcm: AESGCM,
) -> None:
    """
    Background task: receive frames, decrypt, print.
    Runs until the peer disconnects or sends an ERROR: frame.
    Sets _peer_gone so the send loop also exits.
    """
    global _peer_gone
    try:
        while True:
            payload = await read_msg(reader)

            if not payload:
                print_warning("Connection closed by peer / server.")
                _peer_gone.set()
                break

            # Detect plain-text ERROR: frames sent by the server itself
            try:
                text = payload.decode('utf-8')
                if text.startswith('ERROR:'):
                    print_error(f"[Server] {text}")
                    _peer_gone.set()
                    break
            except UnicodeDecodeError:
                pass  # Not a text frame — treat as encrypted

            # AES-GCM encrypted message: first 12 bytes = nonce
            if len(payload) < 28:     # 12-byte nonce + 16-byte GCM tag minimum
                print_warning(f"Malformed frame ({len(payload)} B): {payload.hex()}")
                continue

            nonce      = payload[:12]
            ciphertext = payload[12:]
            try:
                plaintext = aesgcm.decrypt(nonce, ciphertext, None).decode('utf-8')
                print_hex("Enc", payload)
                print_incoming(plaintext)
            except Exception as exc:
                print_error(f"Decryption failed (key mismatch / corruption): {exc}")

    except asyncio.CancelledError:
        pass
    except Exception as exc:
        print_error(f"Receive loop error: {exc}")
        _peer_gone.set()


async def send_messages(
    writer: asyncio.StreamWriter,
    aesgcm: AESGCM,
) -> None:
    """
    Foreground task: read lines from stdin (non-blocking via to_thread),
    encrypt, send.  Also monitors _peer_gone so it exits when the peer
    disconnects even if the user hasn't typed anything.
    """
    global _peer_gone
    try:
        while not _peer_gone.is_set():
            # Read from stdin in a thread to keep the event loop free
            read_task  = asyncio.create_task(
                asyncio.to_thread(sys.stdin.readline)
            )
            gone_task  = asyncio.create_task(_peer_gone.wait())

            done, pending = await asyncio.wait(
                [read_task, gone_task],
                return_when=asyncio.FIRST_COMPLETED,
            )
            for t in pending:
                t.cancel()

            if gone_task in done:
                # Peer left — discard any partial input and stop
                break

            line = read_task.result()
            if not line:        # EOF (Ctrl-D)
                break

            text = line.rstrip('\r\n')
            if not text:
                continue

            if text.strip().lower() == '/exit':
                print_info("Exiting chat…")
                break

            # Encrypt and send
            nonce      = os.urandom(12)
            ciphertext = aesgcm.encrypt(nonce, text.encode('utf-8'), None)
            await write_msg(writer, nonce + ciphertext)
            console.print(
                f"[dim]{ts()}[/dim]  [bold green]You ❯[/bold green] {text}"
            )

    except asyncio.CancelledError:
        pass
    except Exception as exc:
        print_error(f"Send loop error: {exc}")


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────
async def main() -> None:
    global _peer_gone
    _peer_gone = asyncio.Event()  # reset for clean test re-runs

    print_banner()

    # ── Menu ─────────────────────────────────────────────────────────────────
    console.print("  [bold]1.[/bold] Create a new room")
    console.print("  [bold]2.[/bold] Join an existing room")
    console.print()

    while True:
        choice = await asyncio.to_thread(
            lambda: input("  Select (1 or 2): ").strip()
        )
        if choice in ('1', '2'):
            break
        print_warning("Please enter 1 or 2.")

    is_creator = (choice == '1')

    # ── Connect ───────────────────────────────────────────────────────────────
    print_info(f"Connecting to {HOST}:{PORT}…")
    try:
        reader, writer = await asyncio.open_connection(HOST, PORT)
    except Exception as exc:
        print_error(f"Cannot connect to server: {exc}")
        return
    print_success("Connected.")

    try:
        # ── Control phase (plain terminal, before any encryption) ────────────
        if is_creator:
            print_info("Sending CREATE command…")
            await write_str(writer, "CREATE")

            response = await read_str(reader)
            if not response:
                print_error("Server closed the connection without responding.")
                return
            if not response.startswith("CREATED"):
                print_error(f"Server refused room creation: {response}")
                return

            room_code = response.split()[1]
            console.print()
            console.print(Panel(
                f"[bold white]Room Code: [bold cyan]{room_code}[/bold cyan][/bold white]\n"
                "[dim]Share this code with your peer.[/dim]",
                border_style="green",
                expand=False,
            ))
            print_info("Waiting for peer to join (5-minute timeout)…")

            # Block waiting for READY (or timeout ERROR from server)
            ready_msg = await read_str(reader)
            if not ready_msg:
                print_error("Server closed the connection while waiting for peer.")
                return
            if ready_msg != "READY":
                print_error(f"Pairing failed: {ready_msg}")
                return

            print_success("Peer joined!")

        else:
            room_code = (await asyncio.to_thread(
                lambda: input("  Enter the 6-character Room Code: ").strip().upper()
            ))
            if not room_code:
                print_error("Room code cannot be empty.")
                return

            print_info(f"Sending JOIN {room_code}…")
            await write_str(writer, f"JOIN {room_code}")

            response = await read_str(reader)
            if not response:
                print_error("Server closed the connection without responding.")
                return
            if response != "JOINED":
                print_error(f"Could not join room: {response}")
                return

            print_success("Joined room!")

        # ── X25519 + HKDF handshake ───────────────────────────────────────────
        console.print()
        console.print(Rule("[bold cyan]E2E Handshake[/bold cyan]"))
        try:
            derived_key = await perform_handshake(reader, writer, is_creator)
        except Exception as exc:
            print_error(f"Handshake failed: {exc}")
            return

        fingerprint = derived_key.hex()
        # Pretty-print in groups of 4
        fp_groups = ' '.join(
            fingerprint[i:i+4] for i in range(0, len(fingerprint), 4)
        )

        console.print()
        console.print(Panel(
            "[bold green]✔  E2E Handshake Complete[/bold green]\n\n"
            "[bold white]Safety Number (verify with your peer):[/bold white]\n"
            f"[bold yellow]{fp_groups}[/bold yellow]",
            border_style="green",
            expand=False,
        ))
        console.print()
        console.print(Rule("[bold green]Secure Chat — AES-256-GCM[/bold green]"))
        print_info("Type a message and press Enter.  Type [bold]/exit[/bold] to quit.")
        console.print()

        aesgcm = AESGCM(derived_key)

        # ── Concurrent chat tasks ─────────────────────────────────────────────
        recv_task = asyncio.create_task(receive_messages(reader, aesgcm))
        send_task = asyncio.create_task(send_messages(writer, aesgcm))

        done, pending = await asyncio.wait(
            [recv_task, send_task],
            return_when=asyncio.FIRST_COMPLETED,
        )
        for t in pending:
            t.cancel()
            try:
                await t
            except asyncio.CancelledError:
                pass

    except KeyboardInterrupt:
        print_info("Interrupted.")
    except Exception as exc:
        print_error(f"Unexpected error: {exc}")
    finally:
        console.print()
        print_info("Closing connection…")
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        print_success("Disconnected. Goodbye.")


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        console.print("\n[dim]Exiting.[/dim]")
        sys.exit(0)
