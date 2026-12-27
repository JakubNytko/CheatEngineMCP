#!/usr/bin/env python3
r"""TCP-to-named-pipe relay for the Cheat Engine MCP bridge.

Run this script on Windows while ``ce_mcp_bridge.lua`` is loaded in Cheat
Engine. It accepts the same length-prefixed JSON-RPC frames used by
``mcp_cheatengine.py`` and forwards them to ``\\.\pipe\CE_MCP_Bridge_v99``.

Use this when the MCP server cannot open the Windows named pipe directly, such
as from WSL, a container, or another host.

Bind to 127.0.0.1 unless you intentionally want to expose Cheat Engine control
to another machine.
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import math
import os
import select
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Optional

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from bridge_protocol import (
    DEFAULT_TCP_HOST as DEFAULT_HOST,
    DEFAULT_TCP_PORT as DEFAULT_PORT,
    MAX_FRAME_SIZE_BYTES,
    PIPE_CHUNK_SIZE,
    PIPE_NAME,
    pack_frame,
    validate_frame_size,
)

try:
    import pywintypes
    import win32event
    import win32file
    import winerror
except ImportError as exc:  # pragma: no cover - Windows-only helper
    print("ce_tcp_relay.py must run on Windows with pywin32 installed.", file=sys.stderr)
    raise SystemExit(1) from exc


DEFAULT_IDLE_TIMEOUT = 120.0
DEFAULT_PIPE_IO_TIMEOUT = 60.0
AUTH_TIMEOUT_SECONDS = 5.0
LOCK_WAIT_TIMEOUT_SECONDS = 5.0
AUTH_RATE_LIMIT_MAX_FAILURES = 5
AUTH_RATE_LIMIT_WINDOW_SECONDS = 60.0
AUTH_RATE_LIMIT_MAX_ENTRIES = 1024
MAX_CONCURRENT_CONNECTIONS = 64

AUTH_TOKEN = ""
IDLE_TIMEOUT: Optional[float] = DEFAULT_IDLE_TIMEOUT
PIPE_IO_TIMEOUT: Optional[float] = DEFAULT_PIPE_IO_TIMEOUT
TLS_CONTEXT: Optional[ssl.SSLContext] = None

_ACTIVE_SESSION_LOCK = threading.Lock()
_SHARED_PIPE_HANDLE = None
_SHARED_PIPE_EVENT = None
_AUTH_RATE_LOCK = threading.Lock()
_AUTH_FAILURES: dict[str, list[float]] = {}


def _prune_auth_failures_locked(cutoff: float) -> None:
    """Remove expired entries and enforce a hard cap (caller holds _AUTH_RATE_LOCK)."""
    stale_keys = []
    for ip, stamps in _AUTH_FAILURES.items():
        fresh = [t for t in stamps if t > cutoff]
        if fresh:
            _AUTH_FAILURES[ip] = fresh
        else:
            stale_keys.append(ip)
    for ip in stale_keys:
        _AUTH_FAILURES.pop(ip, None)
    if len(_AUTH_FAILURES) >= AUTH_RATE_LIMIT_MAX_ENTRIES:
        overflow = (len(_AUTH_FAILURES) - AUTH_RATE_LIMIT_MAX_ENTRIES) + 1
        oldest_keys = sorted(_AUTH_FAILURES.keys(), key=lambda k: _AUTH_FAILURES[k][-1])[:overflow]
        for ip in oldest_keys:
            _AUTH_FAILURES.pop(ip, None)


def _is_rate_limited(client_ip: str) -> bool:
    now = time.monotonic()
    cutoff = now - AUTH_RATE_LIMIT_WINDOW_SECONDS
    with _AUTH_RATE_LOCK:
        stamps = [t for t in _AUTH_FAILURES.get(client_ip, []) if t > cutoff]
        if stamps:
            _AUTH_FAILURES[client_ip] = stamps
        else:
            _AUTH_FAILURES.pop(client_ip, None)
        return len(stamps) >= AUTH_RATE_LIMIT_MAX_FAILURES


def _record_auth_failure(client_ip: str) -> None:
    now = time.monotonic()
    cutoff = now - AUTH_RATE_LIMIT_WINDOW_SECONDS
    with _AUTH_RATE_LOCK:
        if len(_AUTH_FAILURES) >= AUTH_RATE_LIMIT_MAX_ENTRIES and client_ip not in _AUTH_FAILURES:
            _prune_auth_failures_locked(cutoff)
        stamps = [t for t in _AUTH_FAILURES.get(client_ip, []) if t > cutoff]
        stamps.append(now)
        _AUTH_FAILURES[client_ip] = stamps


def _clear_auth_failures(client_ip: str) -> None:
    with _AUTH_RATE_LOCK:
        _AUTH_FAILURES.pop(client_ip, None)


def _client_disconnected(sock: Optional[socket.socket]) -> bool:
    """Non-blocking check whether the TCP peer has closed the connection.

    For TLS sockets (ssl.SSLSocket), peeks the underlying OS socket via
    ``socket.socket.recv(..., MSG_PEEK)`` only when ``sock.pending() == 0`` so
    buffered TLS application data is never disturbed while TCP FIN/EOF is still
    detected immediately.
    """
    if sock is None:
        return False
    try:
        if isinstance(sock, ssl.SSLSocket) and sock.pending() > 0:
            return False
        readable, _, _ = select.select([sock], [], [], 0.0)
        if not readable:
            return False
        peek = socket.socket.recv(sock, 1, socket.MSG_PEEK)
        return peek == b""
    except BlockingIOError:
        return False
    except (OSError, ValueError):
        return True


def _wait_overlapped(handle, overlapped, deadline: Optional[float], client_sock: Optional[socket.socket] = None) -> int:
    """Wait for an overlapped Win32 pipe operation with deadline & TCP disconnect cancellation."""
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                try:
                    win32file.CancelIo(handle)
                    win32event.WaitForSingleObject(overlapped.hEvent, 500)
                except pywintypes.error:
                    pass
                raise TimeoutError("Cheat Engine pipe operation timed out.")
            slice_ms = max(1, min(250, int(remaining * 1000)))
        else:
            slice_ms = 250

        rc = win32event.WaitForSingleObject(overlapped.hEvent, slice_ms)
        if rc == win32event.WAIT_OBJECT_0:
            return win32file.GetOverlappedResult(handle, overlapped, True)
        if rc == win32event.WAIT_TIMEOUT:
            if _client_disconnected(client_sock):
                try:
                    win32file.CancelIo(handle)
                    win32event.WaitForSingleObject(overlapped.hEvent, 500)
                except pywintypes.error:
                    pass
                raise ConnectionError("TCP client disconnected while waiting for Cheat Engine pipe.")
            continue
        raise ConnectionError(f"Pipe wait failed with status {rc}")


def read_socket_exact(sock: socket.socket, size: int) -> Optional[bytes]:
    """Read exactly size bytes, returning None on clean peer disconnect."""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            if remaining == size:
                return None
            raise ConnectionError("TCP client disconnected mid-frame.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_pipe_exact(
    handle,
    size: int,
    event=None,
    deadline: Optional[float] = None,
    client_sock: Optional[socket.socket] = None,
) -> bytes:
    """Read exactly size bytes from a Windows named pipe (overlapped when event is provided)."""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk_cap = min(remaining, PIPE_CHUNK_SIZE)
        if event is None:
            chunk = win32file.ReadFile(handle, chunk_cap)[1]
            if not chunk:
                raise ConnectionError("Cheat Engine pipe closed mid-frame.")
            chunks.append(chunk)
            remaining -= len(chunk)
        else:
            buf = win32file.AllocateReadBuffer(chunk_cap)
            win32event.ResetEvent(event)
            overlapped = pywintypes.OVERLAPPED()
            overlapped.hEvent = event
            err, _ = win32file.ReadFile(handle, buf, overlapped)
            if err == winerror.ERROR_IO_PENDING:
                n = _wait_overlapped(handle, overlapped, deadline, client_sock)
            elif err == 0 or err == winerror.ERROR_MORE_DATA:
                n = win32file.GetOverlappedResult(handle, overlapped, True)
            else:
                raise ConnectionError(f"Cheat Engine pipe read failed with Win32 error {err}")
            if n <= 0:
                raise ConnectionError("Cheat Engine pipe closed mid-frame.")
            chunks.append(bytes(buf[:n]))
            remaining -= n
    return b"".join(chunks)


def write_pipe_exact(
    handle,
    data: bytes,
    event=None,
    deadline: Optional[float] = None,
    client_sock: Optional[socket.socket] = None,
) -> None:
    """Write all bytes to a Windows named pipe, handling partial writes (overlapped when event is provided)."""
    view = memoryview(data)
    total = len(view)
    written = 0
    while written < total:
        chunk = bytes(view[written : written + PIPE_CHUNK_SIZE])
        if event is None:
            _, count = win32file.WriteFile(handle, chunk)
        else:
            win32event.ResetEvent(event)
            overlapped = pywintypes.OVERLAPPED()
            overlapped.hEvent = event
            err, _ = win32file.WriteFile(handle, chunk, overlapped)
            if err == winerror.ERROR_IO_PENDING:
                count = _wait_overlapped(handle, overlapped, deadline, client_sock)
            elif err == 0:
                count = win32file.GetOverlappedResult(handle, overlapped, True)
            else:
                raise ConnectionError(f"Cheat Engine pipe write failed with Win32 error {err}")
        if count <= 0:
            raise ConnectionError("Cheat Engine pipe closed while writing frame.")
        written += count


def send_frame(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(pack_frame(payload))


def open_pipe():
    return win32file.CreateFile(
        PIPE_NAME,
        win32file.GENERIC_READ | win32file.GENERIC_WRITE,
        0,
        None,
        win32file.OPEN_EXISTING,
        win32file.FILE_FLAG_OVERLAPPED,
        None,
    )


def _close_shared_pipe() -> None:
    """Close the shared CE pipe handle/event (caller MUST hold _ACTIVE_SESSION_LOCK)."""
    global _SHARED_PIPE_HANDLE, _SHARED_PIPE_EVENT
    if _SHARED_PIPE_HANDLE is not None:
        try:
            win32file.CloseHandle(_SHARED_PIPE_HANDLE)
        except pywintypes.error:
            pass
        _SHARED_PIPE_HANDLE = None
    if _SHARED_PIPE_EVENT is not None:
        try:
            win32file.CloseHandle(_SHARED_PIPE_EVENT)
        except pywintypes.error:
            pass
        _SHARED_PIPE_EVENT = None


def _ensure_shared_pipe():
    """Ensure the shared overlapped CE pipe is open (caller MUST hold _ACTIVE_SESSION_LOCK)."""
    global _SHARED_PIPE_HANDLE, _SHARED_PIPE_EVENT
    if _SHARED_PIPE_HANDLE is None:
        _SHARED_PIPE_HANDLE = open_pipe()
        _SHARED_PIPE_EVENT = win32event.CreateEvent(None, True, False, None)
    return _SHARED_PIPE_HANDLE, _SHARED_PIPE_EVENT


def _auth_error_payload(message: str, code: int = -32001) -> bytes:
    return json.dumps({
        "jsonrpc": "2.0",
        "id": None,
        "success": False,
        "error": {"code": code, "message": message},
    }).encode("utf-8")


class RelayHandler(socketserver.BaseRequestHandler):
    """Relay TCP client frames to the shared CE named pipe (per-request locking)."""

    def setup(self) -> None:
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if IDLE_TIMEOUT is not None and IDLE_TIMEOUT > 0:
            self.request.settimeout(IDLE_TIMEOUT)

    def _wrap_tls_if_enabled(self) -> None:
        if TLS_CONTEXT is None:
            return
        prev_timeout = self.request.gettimeout()
        self.request.settimeout(AUTH_TIMEOUT_SECONDS)
        # wrap_socket takes ownership of the original descriptor. After a
        # rejected handshake that socket is already closed.
        self.request = TLS_CONTEXT.wrap_socket(self.request, server_side=True)
        self.request.settimeout(prev_timeout)

    def finish(self) -> None:
        # socketserver will close the original (now detached) TCP socket.
        if isinstance(self.request, ssl.SSLSocket):
            self.request.close()

    def _authenticate(self, peer: str, client_ip: str) -> bool:
        if not AUTH_TOKEN:
            return True
        if _is_rate_limited(client_ip):
            print(f"[relay] Rate-limited client: {peer}", file=sys.stderr, flush=True)
            send_frame(self.request, _auth_error_payload("Too many failed authentication attempts"))
            return False
        prev_timeout = self.request.gettimeout()
        self.request.settimeout(AUTH_TIMEOUT_SECONDS)
        try:
            auth_header = read_socket_exact(self.request, 4)
            if auth_header is None:
                return False
            auth_len = struct.unpack("<I", auth_header)[0]
            if auth_len <= 0 or auth_len > 4096:
                _record_auth_failure(client_ip)
                send_frame(self.request, _auth_error_payload("Invalid auth frame"))
                return False
            auth_body = read_socket_exact(self.request, auth_len)
            if auth_body is None:
                return False
        finally:
            self.request.settimeout(prev_timeout)
        try:
            msg = json.loads(auth_body.decode("utf-8"))
            token = msg.get("auth_token") if isinstance(msg, dict) else None
            provided = token.encode("utf-8") if isinstance(token, str) else b""
        except (UnicodeError, ValueError, RecursionError):
            provided = b""
        if not hmac.compare_digest(provided, AUTH_TOKEN.encode("utf-8")):
            _record_auth_failure(client_ip)
            print(f"[relay] Rejected unauthorized client: {peer}", file=sys.stderr, flush=True)
            send_frame(self.request, _auth_error_payload("Unauthorized"))
            return False
        _clear_auth_failures(client_ip)
        send_frame(self.request, json.dumps({"success": True}).encode("utf-8"))
        return True

    def _exchange_with_pipe(self, req_header: bytes, req_body: bytes) -> bytes:
        deadline = (
            time.monotonic() + PIPE_IO_TIMEOUT
            if PIPE_IO_TIMEOUT is not None and PIPE_IO_TIMEOUT > 0
            else None
        )
        try:
            handle, event = _ensure_shared_pipe()
            write_pipe_exact(handle, req_header, event=event, deadline=deadline, client_sock=self.request)
            write_pipe_exact(handle, req_body, event=event, deadline=deadline, client_sock=self.request)
            resp_header = read_pipe_exact(handle, 4, event=event, deadline=deadline, client_sock=self.request)
            resp_len = struct.unpack("<I", resp_header)[0]
            validate_frame_size(resp_len, "response")
            resp_body = read_pipe_exact(handle, resp_len, event=event, deadline=deadline, client_sock=self.request)
            return resp_header + resp_body
        except Exception:
            _close_shared_pipe()
            raise

    def handle(self) -> None:
        client_ip = str(self.client_address[0])
        peer = f"{client_ip}:{self.client_address[1]}"
        print(f"[relay] TCP client connected: {peer}", file=sys.stderr, flush=True)
        try:
            self._wrap_tls_if_enabled()
            if not self._authenticate(peer, client_ip):
                return
            while True:
                req_header = read_socket_exact(self.request, 4)
                if req_header is None:
                    break
                req_len = struct.unpack("<I", req_header)[0]
                validate_frame_size(req_len, "request")
                req_body = read_socket_exact(self.request, req_len)
                if req_body is None:
                    raise ConnectionError("TCP client disconnected before request body.")

                acquired = _ACTIVE_SESSION_LOCK.acquire(timeout=LOCK_WAIT_TIMEOUT_SECONDS)
                if not acquired:
                    print(f"[relay] Busy while forwarding request for {peer}", file=sys.stderr, flush=True)
                    send_frame(
                        self.request,
                        json.dumps({
                            "jsonrpc": "2.0",
                            "error": {"code": -32000, "message": "Relay busy: another request is in progress"},
                            "id": None,
                        }).encode("utf-8"),
                    )
                    continue
                try:
                    resp_frame = self._exchange_with_pipe(req_header, req_body)
                finally:
                    _ACTIVE_SESSION_LOCK.release()

                self.request.sendall(resp_frame)
        except (socket.timeout, TimeoutError):
            print(f"[relay] Client timed out: {peer}", file=sys.stderr, flush=True)
        except ssl.SSLError as exc:
            print(f"[relay] TLS error for {peer}: {exc}", file=sys.stderr, flush=True)
        except pywintypes.error as exc:
            print(f"[relay] Windows pipe error for {peer}: {exc}", file=sys.stderr, flush=True)
        except (ConnectionError, OSError) as exc:
            print(f"[relay] Connection ended for {peer}: {exc}", file=sys.stderr, flush=True)
        finally:
            print(f"[relay] TCP client disconnected: {peer}", file=sys.stderr, flush=True)


class RelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    max_connections = MAX_CONCURRENT_CONNECTIONS

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._conn_semaphore = threading.BoundedSemaphore(self.max_connections)

    def process_request(self, request, client_address) -> None:
        if not self._conn_semaphore.acquire(blocking=False):
            print(f"[relay] Connection limit ({self.max_connections}) reached; dropping {client_address}", file=sys.stderr, flush=True)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_semaphore.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()


def _is_loopback_host(host: str) -> bool:
    if host.strip().lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _resolve_address_family(host: str) -> int:
    try:
        ip = ipaddress.ip_address(host)
        return socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    except ValueError:
        return socket.AF_INET


def create_relay_server(host: str, port: int) -> RelayServer:
    family = _resolve_address_family(host)
    server_cls = type("BoundRelayServer", (RelayServer,), {"address_family": family})
    return server_cls((host, port), RelayHandler)


def build_tls_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return ctx


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Relay TCP frames to the Cheat Engine MCP Windows named pipe."
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"TCP bind host (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"TCP bind port (default: {DEFAULT_PORT})")
    parser.add_argument("--pipe", default=PIPE_NAME, help=f"Named pipe path (default: {PIPE_NAME})")
    parser.add_argument(
        "--token",
        default=None,
        help="Shared auth token required from clients (prefer CE_MCP_TCP_TOKEN or --token-file to avoid process-list exposure).",
    )
    parser.add_argument(
        "--token-file",
        help="Path to a UTF-8 file containing the shared auth token (whitespace stripped).",
    )
    parser.add_argument(
        "--tls-cert",
        default=os.environ.get("CE_MCP_TLS_CERT", ""),
        help="Path to PEM TLS certificate file (enables TLS when paired with --tls-key).",
    )
    parser.add_argument(
        "--tls-key",
        default=os.environ.get("CE_MCP_TLS_KEY", ""),
        help="Path to PEM TLS private key file (enables TLS when paired with --tls-cert).",
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=DEFAULT_IDLE_TIMEOUT,
        help=f"Seconds before disconnecting an idle client (0 disables; default: {DEFAULT_IDLE_TIMEOUT:g}).",
    )
    parser.add_argument(
        "--pipe-timeout",
        type=float,
        default=DEFAULT_PIPE_IO_TIMEOUT,
        help=f"Seconds before cancelling a blocked Cheat Engine pipe I/O (0 disables; default: {DEFAULT_PIPE_IO_TIMEOUT:g}).",
    )
    parser.add_argument(
        "--allow-unauthenticated",
        action="store_true",
        help="Explicitly allow binding to a non-loopback address without --token (unsafe).",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not 1 <= args.port <= 65535:
        print("--port must be between 1 and 65535.", file=sys.stderr)
        return 2
    if not math.isfinite(args.idle_timeout) or args.idle_timeout < 0:
        print("--idle-timeout must be finite and >= 0.", file=sys.stderr)
        return 2
    if not math.isfinite(args.pipe_timeout) or args.pipe_timeout < 0:
        print("--pipe-timeout must be finite and >= 0.", file=sys.stderr)
        return 2
    if bool(args.tls_cert) != bool(args.tls_key):
        print("--tls-cert and --tls-key must be specified together.", file=sys.stderr)
        return 2

    resolved_token = ""
    if args.token is not None:
        print(
            "[relay] WARNING: --token on the command line may be visible in local process listings. "
            "Prefer CE_MCP_TCP_TOKEN or --token-file.",
            file=sys.stderr,
            flush=True,
        )
        resolved_token = args.token.strip()
    elif args.token_file is not None:
        try:
            resolved_token = Path(args.token_file).read_text(encoding="utf-8-sig").strip()
        except (OSError, UnicodeError) as exc:
            print(f"[relay] ERROR: Failed to read --token-file: {exc}", file=sys.stderr)
            return 2
    else:
        resolved_token = os.environ.get("CE_MCP_TCP_TOKEN", "").strip()

    if (args.token is not None or args.token_file is not None) and not resolved_token:
        print("[relay] ERROR: Explicit authentication token must be nonempty.", file=sys.stderr)
        return 2

    is_loopback = _is_loopback_host(args.host)
    if not is_loopback and not resolved_token and not args.allow_unauthenticated:
        print(
            "[relay] ERROR: Refusing to bind to non-loopback host without --token/--token-file "
            "(or CE_MCP_TCP_TOKEN). Pass --allow-unauthenticated to override.",
            file=sys.stderr,
        )
        return 2

    tls_ctx = None
    if args.tls_cert and args.tls_key:
        try:
            tls_ctx = build_tls_context(args.tls_cert, args.tls_key)
        except (OSError, ssl.SSLError) as exc:
            print(f"[relay] ERROR: Failed to load TLS cert/key: {exc}", file=sys.stderr)
            return 2

    global PIPE_NAME, AUTH_TOKEN, IDLE_TIMEOUT, PIPE_IO_TIMEOUT, TLS_CONTEXT
    PIPE_NAME = args.pipe
    AUTH_TOKEN = resolved_token
    IDLE_TIMEOUT = args.idle_timeout if args.idle_timeout > 0 else None
    PIPE_IO_TIMEOUT = args.pipe_timeout if args.pipe_timeout > 0 else None
    TLS_CONTEXT = tls_ctx

    print(
        f"[relay] Listening on {args.host}:{args.port}; forwarding to {PIPE_NAME} "
        f"(auth={'enabled' if AUTH_TOKEN else 'disabled'}, tls={'enabled' if TLS_CONTEXT else 'disabled'}, "
        f"idle_timeout={IDLE_TIMEOUT or 'none'}, pipe_timeout={PIPE_IO_TIMEOUT or 'none'})",
        file=sys.stderr,
        flush=True,
    )
    if not is_loopback and TLS_CONTEXT is None:
        print(
            "[relay] WARNING: non-loopback bind exposes Cheat Engine control over plaintext TCP. "
            "Enable --tls-cert/--tls-key or use an SSH/WireGuard tunnel on untrusted networks.",
            file=sys.stderr,
            flush=True,
        )

    with create_relay_server(args.host, args.port) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n[relay] Stopping.", file=sys.stderr, flush=True)
        finally:
            with _ACTIVE_SESSION_LOCK:
                _close_shared_pipe()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
