from __future__ import annotations

import base64
import os
import queue
import socket
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    import socks
except Exception:
    socks = None

from shared.config import load_yaml, save_yaml
from shared.crypto import SessionCipher, build_hash, generate_rsa_pair, random_salt, rsa_decrypt, verify_hash
from shared.logging_utils import setup_logger
from shared.protocol import FramedSocket, SecureChannel


@dataclass
class Pairing:
    target_name: str
    remote_secret: str
    local_port: int
    remote_port: int
    auto_connect: bool = True
    tunnel_id: str | None = None
    status: str = "idle"
    last_error: str = ""


@dataclass
class StreamState:
    stream_id: str
    tunnel_id: str
    sock: socket.socket
    mode: str
    pending: dict[int, tuple[bytes, float]] = field(default_factory=dict)
    seen: set[int] = field(default_factory=set)
    next_seq: int = 1
    ready: threading.Event = field(default_factory=threading.Event)
    closed: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)


class RuntimeControlProxy:
    def __init__(self, runtime: "ClientRuntime"):
        self.runtime = runtime

    def get_state(self) -> dict[str, Any]:
        return self.runtime.get_state()

    def list_clients(self) -> dict[str, Any]:
        return self.runtime.fetch_remote_clients()

    def save_pairing(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.runtime.save_pairing(payload)

    def delete_pairing(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.runtime.delete_pairing(payload["target_name"], int(payload["local_port"]), int(payload["remote_port"]))

    def connect_pairing(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.runtime.connect_pairing(payload["target_name"], int(payload["local_port"]), int(payload["remote_port"]))

    def disconnect_pairing(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.runtime.disconnect_pairing(payload["target_name"], int(payload["local_port"]), int(payload["remote_port"]))


class ControlServer:
    def __init__(self, runtime: "ClientRuntime"):
        self.runtime = runtime
        self.logger = runtime.logger
        self.endpoint = runtime.control_endpoint
        self.sock: socket.socket | None = None
        self.stop_event = threading.Event()

    def start(self) -> None:
        if os.name == "nt":
            host, port = self.endpoint
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.bind((host, port))
        else:
            path = Path(self.endpoint)
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                path.unlink()
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.bind(str(path))
        self.sock.listen(8)
        threading.Thread(target=self._loop, daemon=True, name="control-server").start()

    def _loop(self) -> None:
        assert self.sock is not None
        while not self.stop_event.is_set():
            try:
                client, _ = self.sock.accept()
                threading.Thread(target=self._worker, args=(client,), daemon=True).start()
            except Exception as exc:
                self.logger.exception("control accept error: %s", exc)
                time.sleep(1)

    def _worker(self, client: socket.socket) -> None:
        framed = FramedSocket(client)
        try:
            while True:
                req = framed.recv_json()
                action = req.get("action")
                if action == "get_state":
                    framed.send_json({"ok": True, "data": self.runtime.get_state()})
                elif action == "list_clients":
                    framed.send_json({"ok": True, "data": self.runtime.fetch_remote_clients()})
                elif action == "save_pairing":
                    framed.send_json(self.runtime.save_pairing(req.get("payload", {})))
                elif action == "delete_pairing":
                    payload = req.get("payload", {})
                    framed.send_json(self.runtime.delete_pairing(payload.get("target_name", ""), int(payload.get("local_port", 0)), int(payload.get("remote_port", 0))))
                elif action == "connect_pairing":
                    payload = req.get("payload", {})
                    framed.send_json(self.runtime.connect_pairing(payload.get("target_name", ""), int(payload.get("local_port", 0)), int(payload.get("remote_port", 0))))
                elif action == "disconnect_pairing":
                    payload = req.get("payload", {})
                    framed.send_json(self.runtime.disconnect_pairing(payload.get("target_name", ""), int(payload.get("local_port", 0)), int(payload.get("remote_port", 0))))
                else:
                    framed.send_json({"ok": False, "message": f"unknown action {action}"})
        except Exception:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass


class SocketControlClient:
    def __init__(self, endpoint: Any):
        self.endpoint = endpoint

    def _request(self, action: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        if os.name == "nt":
            host, port = self.endpoint
            sock = socket.create_connection((host, port), timeout=10)
        else:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect(str(self.endpoint))
        framed = FramedSocket(sock)
        try:
            framed.send_json({"action": action, "payload": payload or {}})
            return framed.recv_json()
        finally:
            sock.close()

    def get_state(self) -> dict[str, Any]:
        return self._request("get_state")["data"]

    def list_clients(self) -> dict[str, Any]:
        return self._request("list_clients")["data"]

    def save_pairing(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("save_pairing", payload)

    def delete_pairing(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("delete_pairing", payload)

    def connect_pairing(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("connect_pairing", payload)

    def disconnect_pairing(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("disconnect_pairing", payload)


class ClientRuntime:
    def __init__(self, config_path: str | Path):
        self.config_path = Path(config_path)
        self.config = load_yaml(self.config_path)
        self.server_host = self.config.get("server", {}).get("host", "127.0.0.1")
        self.server_port = int(self.config.get("server", {}).get("port", 4000))
        self.timeout = int(self.config.get("server", {}).get("timeout_seconds", 10))
        self.name = self.config.get("client", {}).get("name", "node-a")
        self.secret = self.config.get("client", {}).get("secret", "change-me")
        proxy = self.config.get("server", {}).get("socks_proxy", "localhost:10808")
        self.proxy_host, self.proxy_port = proxy.split(":", 1) if ":" in str(proxy) else ("", "")
        self.use_proxy = bool(self.config.get("server", {}).get("use_socks_proxy", False))
        self.forward_host = self.config.get("client", {}).get("forward_host", "127.0.0.1")
        self.log_path = ROOT / "客户端" / self.config.get("client", {}).get("log_file", "client.log")
        self.logger = setup_logger(f"tunnel.client.{self.name}", self.log_path)
        self.control_endpoint = self._build_control_endpoint()
        self.private_key, self.public_key = self._load_or_create_keys()
        self.stop_event = threading.Event()
        self.connected = threading.Event()
        self.channel: SecureChannel | None = None
        self.channel_lock = threading.Lock()
        self.pairings: list[Pairing] = [Pairing(**item) for item in self.config.get("pairings", [])]
        self.remote_clients: list[dict[str, Any]] = []
        self.listeners: dict[str, socket.socket] = {}
        self.streams: dict[str, StreamState] = {}
        self.message_queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self.control_server = ControlServer(self)

    def _build_control_endpoint(self):
        if os.name == "nt":
            return ("127.0.0.1", int(self.config.get("client", {}).get("control_port", 4051)))
        return self.config.get("client", {}).get("control_socket", "/tmp/relay_tunnel_control.sock")

    def _load_or_create_keys(self) -> tuple[bytes, bytes]:
        key_dir = ROOT / "客户端" / "keys"
        key_dir.mkdir(parents=True, exist_ok=True)
        private_path = key_dir / f"{self.name}_private.pem"
        public_path = key_dir / f"{self.name}_public.pem"
        if private_path.exists() and public_path.exists():
            return private_path.read_bytes(), public_path.read_bytes()
        private_key, public_key = generate_rsa_pair()
        private_path.write_bytes(private_key)
        public_path.write_bytes(public_key)
        return private_key, public_key

    def start(self, with_control: bool = True) -> None:
        if with_control:
            self.control_server.start()
        threading.Thread(target=self._connection_supervisor, daemon=True, name="server-link").start()

    def run_forever(self) -> None:
        self.start(with_control=True)
        while not self.stop_event.is_set():
            time.sleep(1)

    def _make_server_socket(self) -> socket.socket:
        if self.use_proxy and socks is not None:
            sock = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
            sock.set_proxy(socks.SOCKS5, self.proxy_host, int(self.proxy_port))
            return sock
        return socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def _connection_supervisor(self) -> None:
        while not self.stop_event.is_set():
            try:
                self._connect_and_loop()
            except Exception as exc:
                self.connected.clear()
                self.logger.exception("connection loop error: %s", exc)
                time.sleep(3)

    def _connect_and_loop(self) -> None:
        sock = self._make_server_socket()
        sock.settimeout(self.timeout)
        sock.connect((self.server_host, self.server_port))
        sock.settimeout(None)
        framed = FramedSocket(sock)
        salt = random_salt()
        timestamp = int(time.time())
        framed.send_json({"type": "auth_hello", "name": self.name, "salt": salt, "timestamp": timestamp, "proof": build_hash(self.secret, salt, timestamp), "client_public_key": self.public_key.decode("utf-8")})
        response = framed.recv_json()
        if response.get("type") != "auth_ok":
            raise ConnectionError(response.get("reason", "auth failed"))
        session_key = rsa_decrypt(self.private_key, base64.b64decode(response["encrypted_session_key"]))
        self.channel = SecureChannel(framed, SessionCipher(session_key))
        self.connected.set()
        self.logger.info("connected to server %s:%s", self.server_host, self.server_port)
        self.fetch_remote_clients()
        self._auto_connect_pairings()
        threading.Thread(target=self._heartbeat_loop, daemon=True, name="heartbeat").start()
        while not self.stop_event.is_set():
            self._handle_server_message(self.channel.recv())

    def _send(self, payload: dict[str, Any]) -> None:
        if not self.channel:
            raise ConnectionError("server offline")
        self.channel.send(payload)

    def _heartbeat_loop(self) -> None:
        while self.connected.is_set() and not self.stop_event.is_set():
            try:
                self._send({"type": "ping"})
            except Exception:
                self.connected.clear()
                return
            time.sleep(5)

    def _pairing_key(self, target_name: str, local_port: int, remote_port: int) -> str:
        return f"{target_name}:{local_port}:{remote_port}"

    def _find_pairing(self, target_name: str, local_port: int, remote_port: int) -> Pairing | None:
        for pairing in self.pairings:
            if pairing.target_name == target_name and pairing.local_port == local_port and pairing.remote_port == remote_port:
                return pairing
        return None

    def get_state(self) -> dict[str, Any]:
        return {"client": self.name, "connected": self.connected.is_set(), "server": f"{self.server_host}:{self.server_port}", "remote_clients": self.remote_clients, "pairings": [pairing.__dict__.copy() for pairing in self.pairings], "streams": len(self.streams)}

    def fetch_remote_clients(self) -> dict[str, Any]:
        if not self.connected.is_set():
            return {"clients": self.remote_clients}
        self._send({"type": "list_clients"})
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            try:
                item = self.message_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item.get("type") == "clients_list":
                self.remote_clients = item.get("clients", [])
                return {"clients": self.remote_clients}
        return {"clients": self.remote_clients}

    def save_pairing(self, payload: dict[str, Any]) -> dict[str, Any]:
        pairing = Pairing(target_name=str(payload.get("target_name", "")).strip(), remote_secret=str(payload.get("remote_secret", "")).strip(), local_port=int(payload.get("local_port", 0)), remote_port=int(payload.get("remote_port", 0)), auto_connect=bool(payload.get("auto_connect", True)))
        if not pairing.target_name or not pairing.remote_secret or pairing.local_port <= 0 or pairing.remote_port <= 0:
            return {"ok": False, "message": "invalid pairing fields"}
        existing = self._find_pairing(pairing.target_name, pairing.local_port, pairing.remote_port)
        if existing:
            existing.remote_secret = pairing.remote_secret
            existing.auto_connect = pairing.auto_connect
            existing.status = "saved"
            existing.last_error = ""
        else:
            self.pairings.append(pairing)
        self._persist_pairings()
        return {"ok": True, "message": "saved"}

    def delete_pairing(self, target_name: str, local_port: int, remote_port: int) -> dict[str, Any]:
        pairing = self._find_pairing(target_name, local_port, remote_port)
        if not pairing:
            return {"ok": False, "message": "pairing not found"}
        self.disconnect_pairing(target_name, local_port, remote_port)
        self.pairings = [item for item in self.pairings if item is not pairing]
        self._persist_pairings()
        return {"ok": True, "message": "deleted"}

    def connect_pairing(self, target_name: str, local_port: int, remote_port: int) -> dict[str, Any]:
        pairing = self._find_pairing(target_name, local_port, remote_port)
        if not pairing:
            return {"ok": False, "message": "pairing not found"}
        self._open_tunnel(pairing)
        return {"ok": True, "message": "connecting"}

    def disconnect_pairing(self, target_name: str, local_port: int, remote_port: int) -> dict[str, Any]:
        pairing = self._find_pairing(target_name, local_port, remote_port)
        if not pairing:
            return {"ok": False, "message": "pairing not found"}
        if pairing.tunnel_id:
            try:
                self._send({"type": "close_tunnel", "tunnel_id": pairing.tunnel_id})
            except Exception:
                pass
        listener = self.listeners.pop(self._pairing_key(pairing.target_name, pairing.local_port, pairing.remote_port), None)
        if listener:
            try:
                listener.close()
            except OSError:
                pass
        pairing.tunnel_id = None
        pairing.status = "stopped"
        pairing.last_error = ""
        return {"ok": True, "message": "stopped"}

    def _persist_pairings(self) -> None:
        self.config["pairings"] = [{"target_name": item.target_name, "remote_secret": item.remote_secret, "local_port": item.local_port, "remote_port": item.remote_port, "auto_connect": item.auto_connect} for item in self.pairings]
        save_yaml(self.config_path, self.config)

    def _auto_connect_pairings(self) -> None:
        for pairing in list(self.pairings):
            if pairing.auto_connect:
                try:
                    self._open_tunnel(pairing)
                except Exception as exc:
                    pairing.status = "error"
                    pairing.last_error = str(exc)

    def _open_tunnel(self, pairing: Pairing) -> None:
        if not self.connected.is_set():
            raise ConnectionError("server offline")
        request_id = uuid.uuid4().hex
        salt = random_salt()
        timestamp = int(time.time())
        pairing.status = "authorizing"
        pairing.last_error = ""
        self._send({"type": "open_tunnel_request", "request_id": request_id, "target_name": pairing.target_name, "target_port": pairing.remote_port, "listen_port": pairing.local_port, "salt": salt, "timestamp": timestamp, "proof": build_hash(pairing.remote_secret, salt, timestamp)})

    def _handle_server_message(self, message: dict[str, Any]) -> None:
        msg_type = message.get("type")
        if msg_type == "pong":
            return
        if msg_type == "clients_list":
            self.remote_clients = message.get("clients", [])
            self.message_queue.put(message)
            return
        if msg_type == "tunnel_auth_request":
            self._handle_tunnel_auth_request(message)
            return
        if msg_type == "tunnel_opened":
            self._handle_tunnel_opened(message)
            return
        if msg_type == "tunnel_denied":
            self._handle_tunnel_denied(message)
            return
        if msg_type == "incoming_stream":
            self._handle_incoming_stream(message)
            return
        if msg_type == "stream_ready":
            self._handle_stream_ready(message)
            return
        if msg_type == "stream_chunk":
            self._handle_stream_chunk(message)
            return
        if msg_type == "stream_ack":
            self._handle_stream_ack(message)
            return
        if msg_type in {"stream_end", "stream_error"}:
            self._handle_stream_close(message)
            return
        if msg_type == "tunnel_closed":
            self._handle_tunnel_closed(message)
            return

    def _handle_tunnel_auth_request(self, message: dict[str, Any]) -> None:
        accepted = verify_hash(self.secret, str(message.get("salt", "")), int(message.get("timestamp", 0)), str(message.get("proof", "")), self.timeout)
        self._send({"type": "tunnel_auth_response", "request_id": message.get("request_id"), "accepted": accepted, "reason": "ok" if accepted else "remote secret mismatch"})

    def _handle_tunnel_opened(self, message: dict[str, Any]) -> None:
        pairing = self._find_pairing(message.get("peer", ""), int(message.get("listen_port", 0)), int(message.get("target_port", 0)))
        if not pairing:
            return
        pairing.tunnel_id = message.get("tunnel_id")
        pairing.status = "active"
        self._start_listener(pairing)

    def _handle_tunnel_denied(self, message: dict[str, Any]) -> None:
        for pairing in self.pairings:
            if pairing.status == "authorizing":
                pairing.status = "denied"
                pairing.last_error = message.get("reason", "denied")

    def _handle_tunnel_closed(self, message: dict[str, Any]) -> None:
        tunnel_id = message.get("tunnel_id")
        for pairing in self.pairings:
            if pairing.tunnel_id == tunnel_id:
                self.disconnect_pairing(pairing.target_name, pairing.local_port, pairing.remote_port)
                break

    def _start_listener(self, pairing: Pairing) -> None:
        key = self._pairing_key(pairing.target_name, pairing.local_port, pairing.remote_port)
        if key in self.listeners:
            return
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", pairing.local_port))
        listener.listen(32)
        self.listeners[key] = listener
        threading.Thread(target=self._listener_loop, args=(pairing, listener), daemon=True, name=f"listen-{pairing.local_port}").start()

    def _listener_loop(self, pairing: Pairing, listener: socket.socket) -> None:
        while pairing.tunnel_id and not self.stop_event.is_set():
            try:
                conn, _ = listener.accept()
                conn.settimeout(None)
                stream_id = uuid.uuid4().hex
                stream = StreamState(stream_id=stream_id, tunnel_id=pairing.tunnel_id, sock=conn, mode="outbound")
                self.streams[stream_id] = stream
                self._send({"type": "start_stream", "tunnel_id": pairing.tunnel_id, "stream_id": stream_id})
                threading.Thread(target=self._await_stream_ready_then_read, args=(stream,), daemon=True).start()
                threading.Thread(target=self._resend_loop, args=(stream,), daemon=True).start()
            except OSError:
                return
            except Exception as exc:
                pairing.last_error = str(exc)
                self.logger.exception("listener error on %s", pairing.local_port)

    def _await_stream_ready_then_read(self, stream: StreamState) -> None:
        if not stream.ready.wait(self.timeout):
            self._close_stream(stream.stream_id, "ready timeout")
            return
        self._socket_reader(stream)

    def _handle_incoming_stream(self, message: dict[str, Any]) -> None:
        stream_id = str(message.get("stream_id"))
        tunnel_id = str(message.get("tunnel_id"))
        target_port = int(message.get("target_port", 0))
        try:
            local_sock = socket.create_connection((self.forward_host, target_port), timeout=self.timeout)
            local_sock.settimeout(None)
            stream = StreamState(stream_id=stream_id, tunnel_id=tunnel_id, sock=local_sock, mode="inbound")
            stream.ready.set()
            self.streams[stream_id] = stream
            self._send({"type": "stream_ready", "stream_id": stream_id, "tunnel_id": tunnel_id})
            threading.Thread(target=self._socket_reader, args=(stream,), daemon=True).start()
            threading.Thread(target=self._resend_loop, args=(stream,), daemon=True).start()
        except Exception as exc:
            self._send({"type": "stream_error", "stream_id": stream_id, "tunnel_id": tunnel_id, "reason": str(exc)})

    def _handle_stream_ready(self, message: dict[str, Any]) -> None:
        stream = self.streams.get(str(message.get("stream_id")))
        if stream:
            stream.ready.set()

    def _socket_reader(self, stream: StreamState) -> None:
        try:
            while not stream.closed.is_set():
                data = stream.sock.recv(65535)
                if not data:
                    break
                with stream.lock:
                    seq = stream.next_seq
                    stream.next_seq += 1
                    stream.pending[seq] = (data, time.time())
                self._send({"type": "stream_chunk", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "seq": seq, "payload": base64.b64encode(data).decode("ascii")})
        except Exception as exc:
            self.logger.exception("stream reader error %s: %s", stream.stream_id, exc)
        finally:
            try:
                self._send({"type": "stream_end", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id})
            except Exception:
                pass
            self._close_stream(stream.stream_id, "socket eof")

    def _handle_stream_chunk(self, message: dict[str, Any]) -> None:
        stream = self.streams.get(str(message.get("stream_id")))
        if not stream:
            return
        seq = int(message.get("seq", 0))
        if seq in stream.seen:
            self._send({"type": "stream_ack", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "seq": seq})
            return
        data = base64.b64decode(message.get("payload", ""))
        try:
            stream.sock.sendall(data)
            stream.seen.add(seq)
            self._send({"type": "stream_ack", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "seq": seq})
        except Exception as exc:
            self._send({"type": "stream_error", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "reason": str(exc)})
            self._close_stream(stream.stream_id, str(exc))

    def _handle_stream_ack(self, message: dict[str, Any]) -> None:
        stream = self.streams.get(str(message.get("stream_id")))
        if not stream:
            return
        seq = int(message.get("seq", 0))
        with stream.lock:
            stream.pending.pop(seq, None)

    def _resend_loop(self, stream: StreamState) -> None:
        while not stream.closed.is_set():
            resend: list[tuple[int, bytes]] = []
            with stream.lock:
                now = time.time()
                for seq, (data, sent_at) in list(stream.pending.items()):
                    if now - sent_at >= self.timeout:
                        stream.pending[seq] = (data, now)
                        resend.append((seq, data))
            for seq, data in resend:
                try:
                    self._send({"type": "stream_chunk", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "seq": seq, "payload": base64.b64encode(data).decode("ascii")})
                except Exception:
                    self._close_stream(stream.stream_id, "resend failed")
                    return
            time.sleep(1)

    def _handle_stream_close(self, message: dict[str, Any]) -> None:
        self._close_stream(str(message.get("stream_id")), str(message.get("reason", "closed")))

    def _close_stream(self, stream_id: str, reason: str) -> None:
        stream = self.streams.pop(stream_id, None)
        if not stream:
            return
        stream.closed.set()
        try:
            stream.sock.close()
        except OSError:
            pass
        self.logger.info("stream %s closed: %s", stream_id, reason)
