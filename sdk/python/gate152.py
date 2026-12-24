"""Local-only 152FREE client. Application code supplies the recipient and retry key."""
from http.client import HTTPConnection
import json
import re
import select
import socket
from uuid import UUID


class GateError(Exception):
    def __init__(self, status, response):
        self.status = status
        self.response = response
        self.operation_id = response.get("operation_id")
        super().__init__(f"HTTP {status} {response.get('error', 'job_error')}")


class _EarlyResponse(Exception):
    pass


def _until_response(connection, chunks):
    # http.client sends the full iterable before calling getresponse(). RU can
    # reject headers or a row before EOF. Stop without sending a final chunk.
    for chunk in chunks:
        if select.select([connection.sock], [], [], 0)[0]:
            raise _EarlyResponse
        yield chunk


def _encode(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False,
                      ensure_ascii=False).encode("utf-8")


def _chunks(rows):
    buffer = bytearray()
    for row in rows:
        line = _encode(row) + b"\n"
        if len(line) > 65536:
            raise ValueError("NDJSON record exceeds 64 KiB")
        if len(buffer) + len(line) > 65536:
            yield bytes(buffer)
            buffer.clear()
        buffer.extend(line)
    if buffer:
        yield bytes(buffer)


def _job_headers(operation, version, key, retry_id):
    if (not re.fullmatch(r"[a-zA-Z0-9._-]{1,80}", operation)
            or operation in (".", "..") or type(version) is not int
            or not 1 <= version <= 4294967295):
        raise ValueError("Invalid operation or version")
    headers = {"Idempotency-Key": key}
    if retry_id is not None:
        headers["X-Retry-Operation"] = str(UUID(retry_id))
    return headers


class _UnixHTTP(HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Gate:
    def __init__(self, token: str, port: int = 18080, timeout: float = 300,
                 *, unix_socket: str | None = None):
        self._token = token
        self.port = port
        self.timeout = timeout
        self.unix_socket = unix_socket

    def _request(self, method, path, recipient, body=None, headers=None):
        conn = (_UnixHTTP(self.unix_socket, self.timeout) if self.unix_socket is not None
                else HTTPConnection("127.0.0.1", self.port, timeout=self.timeout))
        try:
            if body is not None and not isinstance(body, bytes):
                body = _until_response(conn, body)
            try:
                conn.request(method, path, body=body, headers={
                    "Authorization": f"Bearer {self._token}",
                    "X-Recipient": recipient,
                    **(headers or {}),
                })
            except _EarlyResponse:
                pass
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                if conn.sock is None or not select.select([conn.sock], [], [], 0)[0]:
                    raise
            response = conn.getresponse()
            data = json.loads(response.read())
            if response.status not in (200, 202):
                raise GateError(response.status, data)
            return data
        finally:
            conn.close()

    def submit(self, operation: str, version: int, rows, *, recipient: str, key: str,
               retry_id: str | None = None):
        """Pass one dict or an iterable of dicts. Reusing a key raises GateError(409)."""
        headers = _job_headers(operation, version, key, retry_id)
        if isinstance(rows, dict):
            body = _encode(rows)
            mime = "application/json"
        else:
            body = _chunks(rows)
            mime = "application/x-ndjson"
        headers["Content-Type"] = mime
        return self._request("POST", f"/v1/jobs/{operation}/{version}", recipient, body, headers)

    def submit_source(self, operation: str, version: int, *, recipient: str, key: str,
                      retry_id: str | None = None):
        """Ask RU to read the snapshot configured for this operation."""
        headers = _job_headers(operation, version, key, retry_id)
        return self._request("POST", f"/v1/source-jobs/{operation}/{version}", recipient,
                             headers=headers)

    def status(self, operation_id: str, *, recipient: str):
        return self._request("GET", f"/v1/jobs/{UUID(operation_id)}", recipient)
