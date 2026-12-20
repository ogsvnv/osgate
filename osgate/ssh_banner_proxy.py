"""Banner-aware TCP stdio bridge for AsyncSSH ProxyCommand fallback.

The helper waits for the server identification line before exposing the stream
to AsyncSSH, then relays bytes between its stdin/stdout and the TCP socket.
"""
import os
import select
import socket
import sys
import time


_MAX_BANNER_BYTES = 64 * 1024


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _read_banner(sock: socket.socket, timeout: float) -> bytes | None:
    deadline = time.monotonic() + timeout
    banner = bytearray()

    while b"\n" not in banner and len(banner) <= _MAX_BANNER_BYTES:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        readable, _, _ = select.select([sock], [], [], remaining)
        if not readable:
            return None
        try:
            chunk = sock.recv(65536)
        except (BlockingIOError, InterruptedError):
            continue
        if not chunk:
            return b""
        banner.extend(chunk)

    return bytes(banner) if b"\n" in banner else None


def _relay(sock: socket.socket) -> None:
    pending = bytearray()
    stdin_open = True

    while True:
        readers = [sock]
        if stdin_open:
            readers.append(sys.stdin.fileno())
        writers = [sock] if pending else []
        readable, writable, _ = select.select(readers, writers, [])

        if sock in readable:
            data = sock.recv(65536)
            if not data:
                return
            _write_all(sys.stdout.fileno(), data)

        if stdin_open and sys.stdin.fileno() in readable:
            data = os.read(sys.stdin.fileno(), 65536)
            if data:
                pending.extend(data)
            else:
                stdin_open = False

        if sock in writable and pending:
            try:
                sent = sock.send(pending)
            except (BlockingIOError, InterruptedError):
                continue
            if sent <= 0:
                return
            del pending[:sent]

        if not stdin_open and not pending:
            return


def main() -> None:
    if len(sys.argv) < 3:
        print("usage: python -m osgate.ssh_banner_proxy HOST PORT", file=sys.stderr)
        raise SystemExit(64)

    host = sys.argv[1]
    try:
        port = int(sys.argv[2])
        timeout = float(os.environ.get("SWEB_TIMEOUT", "60"))
        if not 1 <= port <= 65535 or timeout <= 0:
            raise ValueError
    except ValueError:
        raise SystemExit(64) from None

    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        raise SystemExit(1) from None

    try:
        sock.setblocking(False)
        banner = _read_banner(sock, timeout)
        if banner is None:
            raise SystemExit(2)
        if not banner:
            raise SystemExit(1)

        sys.stdout.buffer.write(banner)
        sys.stdout.buffer.flush()
        _relay(sock)
    except (BrokenPipeError, ConnectionError, OSError, KeyboardInterrupt):
        pass
    finally:
        sock.close()


if __name__ == "__main__":
    main()
