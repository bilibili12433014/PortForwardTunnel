from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from shared.exceptions import TaskError

from .tasks import FINAL, io_options


WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_LIMIT = 1024 * 1024


class TaskWebSocket:
    def __init__(self, sock, reader):
        self.sock = sock
        self.reader = reader
        self.lock = threading.Lock()

    def _read(self, count):
        data = self.reader.read(count)
        if data is None or len(data) != count:
            raise ConnectionError("WebSocket 连接已断开")
        return data

    def _send(self, opcode, body):
        size = len(body)
        if size > WS_LIMIT:
            raise TaskError("WebSocket 消息过大")
        if size < 126:
            head = bytes([128 | opcode, size])
        elif size < 65536:
            head = bytes([128 | opcode, 126]) + struct.pack("!H", size)
        else:
            head = bytes([128 | opcode, 127]) + struct.pack("!Q", size)
        with self.lock:
            self.sock.sendall(head + body)

    def send(self, value):
        self._send(1, json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    def recv(self):
        fragments = bytearray()
        active = False
        while True:
            first, second = self._read(2)
            fin = bool(first & 128)
            opcode = first & 15
            if first & 112 or not second & 128:
                raise TaskError("无效的 WebSocket 帧")
            size = second & 127
            if size == 126:
                size = struct.unpack("!H", self._read(2))[0]
            elif size == 127:
                size = struct.unpack("!Q", self._read(8))[0]
            if size > WS_LIMIT or (opcode >= 8 and (not fin or size > 125)):
                raise TaskError("无效的 WebSocket 消息长度")
            mask = self._read(4)
            body = bytes(value ^ mask[index % 4] for index, value in enumerate(self._read(size)))
            if opcode == 8:
                with contextlib.suppress(OSError):
                    self._send(8, body)
                raise ConnectionError("WebSocket 连接已关闭")
            if opcode == 9:
                self._send(10, body)
                continue
            if opcode == 10:
                continue
            if (opcode == 1 and active) or (opcode == 0 and not active) or opcode not in (0, 1):
                raise TaskError("无效的 WebSocket 文本消息")
            fragments.extend(body)
            if len(fragments) > WS_LIMIT:
                raise TaskError("WebSocket 消息过大")
            active = True
            if fin:
                value = json.loads(fragments)
                if not isinstance(value, dict):
                    raise TaskError("无效的任务消息")
                return value

    def close(self):
        with contextlib.suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            self.sock.close()


class TaskHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def __init__(self, manager, port):
        self.manager = manager
        self.clients = set()
        self.clients_lock = threading.Lock()
        self.closing = False
        super().__init__(("127.0.0.1", port), TaskRequest)

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def process_request(self, request, address):
        with self.clients_lock:
            if self.closing:
                self.shutdown_request(request)
                return
            self.clients.add(request)
        try:
            super().process_request(request, address)
        except BaseException:
            with self.clients_lock:
                self.clients.discard(request)
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            with self.clients_lock:
                self.clients.discard(request)

    def start(self):
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True, name="task-api").start()

    def handle_error(self, request, address):
        self.manager.runtime.logger.exception("local task API handler failed")

    def close(self):
        with self.clients_lock:
            self.closing = True
            clients = list(self.clients)
        self.shutdown()
        self.server_close()
        for sock in clients:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                sock.close()


class TaskRequest(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, format, *args):
        pass

    def _json(self, status, body):
        data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _credentials(self):
        if self.headers.get("Host") not in ("127.0.0.1", f"127.0.0.1:{self.server.server_port}") or self.headers.get("Origin"):
            raise TaskError("任务 API 只接受本机 CLI 调用")
        scheme, separator, data = self.headers.get("Authorization", "").partition(" ")
        if scheme != "Pairing" or not separator or len(data) > 8192:
            raise TaskError("需要提供目标名称和配对密钥")
        value = json.loads(base64.b64decode(data, validate=True))
        if not isinstance(value, dict):
            raise TaskError("目标凭据格式错误")
        remote, secret = value.get("remote"), value.get("secret")
        if not isinstance(remote, str) or not remote.strip() or not isinstance(secret, str) or not secret:
            raise TaskError("目标名称和配对密钥不能为空")
        return remote, secret

    def _payload(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 256 * 1024 or self.headers.get("Transfer-Encoding"):
            raise TaskError("请求体大小或格式不正确")
        body = json.loads(self.rfile.read(size))
        if not isinstance(body, dict):
            raise TaskError("请求体须为 JSON 对象")
        return body

    def _upgrade(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        connection = [x.strip().lower() for x in self.headers.get("Connection", "").split(",")]
        if self.headers.get("Upgrade", "").lower() != "websocket" or "upgrade" not in connection or \
                self.headers.get("Sec-WebSocket-Version") != "13" or len(base64.b64decode(key, validate=True)) != 16:
            raise TaskError("无效的 WebSocket 握手")
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        digest = hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(digest).decode("ascii"))
        self.end_headers()
        self.upgraded = True
        self.connection.settimeout(None)
        self.close_connection = True
        return TaskWebSocket(self.connection, self.rfile)

    def _command_io(self, job, remote, secret, query):
        offset, cols, rows = io_options(
            int(query.get("offset", ["0"])[0]),
            int(query.get("cols", ["80"])[0]),
            int(query.get("rows", ["24"])[0]),
        )
        link, _ = self.server.manager.open(remote, secret, {
            "op": "io", "uuid": job.uuid, "offset": offset, "cols": cols, "rows": rows,
        })
        try:
            ws = self._upgrade()
            link.send({"type": "start"})

            def input_worker():
                try:
                    while not link.closed:
                        packet = ws.recv()
                        if packet.get("type") not in ("input", "eof"):
                            raise TaskError("无效的命令输入")
                        link.send_io(packet)
                except (OSError, ValueError, TaskError):
                    link.close("本机 I/O 连接已断开")

            threading.Thread(target=input_worker, daemon=True).start()
            try:
                while True:
                    packet = link.recv()
                    ws.send(packet)
                    if packet.get("type") == "output":
                        link.ack_io(packet)
                    if packet.get("type") in ("final", "error"):
                        return
            except OSError as exc:
                with contextlib.suppress(OSError):
                    ws.send({"type": "error", "message": str(exc)})
            finally:
                ws.close()
        finally:
            link.close()

    def _progress(self, job, remote, secret):
        manager = self.server.manager
        snapshot = manager.status(job, remote, secret)
        ws = self._upgrade()
        disconnected = threading.Event()
        with job.condition:
            old = job.progress_socket
            job.progress_socket = ws
            job.condition.notify_all()
        if old is not None:
            old.close()

        def watch():
            try:
                ws.recv()
            except (OSError, ValueError, TaskError):
                pass
            finally:
                disconnected.set()
                with job.condition:
                    job.condition.notify_all()

        threading.Thread(target=watch, daemon=True).start()
        try:
            if snapshot["state"] not in FINAL:
                manager.start_transfer(job, remote, secret)
            last = None
            while True:
                with job.condition:
                    if disconnected.is_set() or job.progress_socket is not ws:
                        return
                    snapshot = job.snapshot()
                    if snapshot == last and snapshot["state"] not in FINAL:
                        job.condition.wait(1)
                        continue
                final = snapshot["state"] in FINAL
                ws.send({"type": "final" if final else "progress", "task": snapshot})
                if final:
                    return
                last = snapshot
        finally:
            ws.close()
            with job.condition:
                if job.progress_socket is ws:
                    job.progress_socket = None

    def _route(self, method):
        self.close_connection = True
        self.upgraded = False
        try:
            remote, secret = self._credentials()
            url = urlsplit(self.path)
            parts = url.path.strip("/").split("/")
            manager = self.server.manager
            if parts == ["tasks"] and method == "POST":
                result = manager.create(remote, secret, self._payload())
                self._json(201, {"ok": True, "task": result})
                return
            if parts[0] != "tasks" or len(parts) not in (2, 3):
                self._json(404, {"ok": False, "error": "未知任务接口"})
                return
            job = manager.get(parts[1], manager.runtime.name, remote)
            if len(parts) == 2 and method == "GET":
                self._json(200, {"ok": True, "task": manager.status(job, remote, secret)})
            elif parts[2:] == ["stop"] and method == "POST":
                args = self._payload()
                result = manager.stop(job, remote, secret, args.get("force", False), args.get("stop_input"))
                self._json(200, {"ok": True, "task": result})
            elif parts[2:] == ["io"] and method == "GET" and job.spec["kind"] == "exec":
                self._command_io(job, remote, secret, parse_qs(url.query))
            elif parts[2:] == ["progress"] and method == "GET" and job.spec["kind"] != "exec":
                self._progress(job, remote, secret)
            else:
                self._json(404, {"ok": False, "error": "未知任务接口"})
        except (TaskError, ValueError, TypeError, OSError, KeyError) as exc:
            if not self.upgraded:
                with contextlib.suppress(OSError):
                    self._json(400, {"ok": False, "error": str(exc)})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")
