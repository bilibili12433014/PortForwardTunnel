from __future__ import annotations

import base64
import os
import socket
import ssl
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from shared.config import load_yaml, save_yaml
from shared.crypto import SessionCipher, build_slow_proof, ensure_self_signed_cert, generate_password_salt, generate_rsa_pair, generate_session_key, random_salt, rsa_encrypt, verify_slow_proof
from shared.logging_utils import setup_logger
from shared.protocol import FramedSocket, SecureChannel


@dataclass
class ClientSession:
    name: str
    socket: socket.socket
    address: tuple[str, int]
    channel: SecureChannel
    public_key: bytes
    last_seen: float
    can_initiate_tunnels: bool
    auth_mode: str


class TunnelServer:
    def __init__(self, config_path: str | Path):
        self.config_path = Path(config_path).resolve()
        self.base_dir = self.config_path.parent
        self.config = load_yaml(self.config_path)
        self.host = self.config.get("server", {}).get("host", "0.0.0.0")
        self.port = int(self.config.get("server", {}).get("port", 4000))
        self.timeout = int(self.config.get("server", {}).get("timeout_seconds", 10))
        self.heartbeat_timeout = max(1.0, float(self.config.get("server", {}).get("heartbeat_timeout_seconds", max(self.timeout * 3, 30))))
        self.log_path = self.base_dir / self.config.get("server", {}).get("log_file", "server.log")
        self.logger = setup_logger("tunnel.server", self.log_path)
        self.server_secret = str(self.config.get("auth", {}).get("server_secret", ""))
        self.super_auth_secret = str(self.config.get("server", {}).get("super_auth_secret", self.config.get("auth", {}).get("super_auth_secret", "")))
        self.client_connect_secrets = self._load_client_connect_secrets()
        self.private_key, self.public_key = self._load_or_create_keys()
        self.tls_context = self._build_tls_context()
        self.clients: dict[str, ClientSession] = {}
        self.pending_tunnels: dict[str, dict[str, Any]] = {}
        self.tunnels: dict[str, dict[str, Any]] = {}
        self.streams: dict[str, dict[str, Any]] = {}
        self.task_links: dict[str, tuple[ClientSession, ClientSession]] = {}
        self.lock = threading.RLock()

    def _tune_tcp_socket(self, sock: socket.socket) -> None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass
        try:
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    def _load_client_connect_secrets(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for item in self.config.get("clients", []):
            if isinstance(item, dict):
                if "name" in item:
                    name = str(item.get("name", "")).strip()
                    secret = str(item.get("connect_auth_secret", "")).strip()
                    if name and secret:
                        result[name] = secret
                    continue
                for name, secret in item.items():
                    name_text = str(name).strip()
                    secret_text = str(secret).strip()
                    if name_text and secret_text:
                        result[name_text] = secret_text
        return result

    def _persist_client_connect_secrets(self) -> None:
        self.config["clients"] = [{name: secret} for name, secret in sorted(self.client_connect_secrets.items())]
        save_yaml(self.config_path, self.config)

    def _load_or_create_keys(self) -> tuple[bytes, bytes]:
        key_dir = self.base_dir / "keys"
        key_dir.mkdir(parents=True, exist_ok=True)
        private_path = key_dir / "server_private.pem"
        public_path = key_dir / "server_public.pem"
        if private_path.exists() and public_path.exists():
            return private_path.read_bytes(), public_path.read_bytes()
        private_key, public_key = generate_rsa_pair()
        private_path.write_bytes(private_key)
        public_path.write_bytes(public_key)
        return private_key, public_key

    def _build_tls_context(self) -> ssl.SSLContext:
        tls_config = self.config.get("tls", {})
        cert_path = self.config_path.parent / tls_config.get("cert_file", "keys/server_cert.pem")
        key_path = self.config_path.parent / tls_config.get("key_file", "keys/server_tls_key.pem")
        ensure_self_signed_cert(cert_path, key_path, common_name=self.config.get("server", {}).get("host", "relay-tunnel"))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        return context

    def start(self) -> None:
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._tune_tcp_socket(server_socket)
        server_socket.bind((self.host, self.port))
        server_socket.listen(128)
        self.logger.info("server started at %s:%s", self.host, self.port)
        threading.Thread(target=self._stale_client_monitor, daemon=True, name="stale-client-monitor").start()
        while True:
            raw_sock, address = server_socket.accept()
            self._tune_tcp_socket(raw_sock)
            threading.Thread(target=self._client_worker, args=(raw_sock, address), daemon=True).start()

    def _stale_client_monitor(self) -> None:
        while True:
            now = time.time()
            stale: list[tuple[str, socket.socket, float]] = []
            with self.lock:
                for session in self.clients.values():
                    age = now - session.last_seen
                    if age > self.heartbeat_timeout:
                        stale.append((session.name, session.socket, age))
            for name, client_sock, age in stale:
                self.logger.warning("client %s heartbeat timeout after %.1fs", name, age)
                self._remove_client(name, client_sock)
                try:
                    client_sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    client_sock.close()
                except OSError:
                    pass
            time.sleep(min(5.0, max(1.0, self.timeout / 2)))

    def _client_worker(self, raw_sock: socket.socket, address: tuple[str, int]) -> None:
        client_sock: socket.socket | None = None
        session_name = None
        try:
            client_sock = self.tls_context.wrap_socket(raw_sock, server_side=True)
            client_sock.settimeout(None)
            framed = FramedSocket(client_sock)
            hello = framed.recv_json()
            if hello.get("type") != "auth_hello":
                raise ValueError("invalid auth hello")
            name = str(hello.get("name", "")).strip()
            salt = str(hello.get("salt", ""))
            timestamp = int(hello.get("timestamp", 0))
            proof_salt = str(hello.get("proof_salt", ""))
            proof = str(hello.get("proof", ""))
            if not name:
                framed.send_json({"type": "auth_fail", "reason": "缺少客户端名称", "code": "missing_name"})
                raise PermissionError("auth failed: missing client name")
            can_initiate_tunnels = False
            auth_mode = ""
            assigned_auth_secret = ""
            auth_secret_used = ""
            client_secret = self.client_connect_secrets.get(name, "")
            if client_secret and verify_slow_proof(client_secret, salt, timestamp, proof_salt, proof, self.timeout):
                can_initiate_tunnels = True
                auth_mode = "full"
                auth_secret_used = client_secret
            elif self.super_auth_secret and verify_slow_proof(self.super_auth_secret, salt, timestamp, proof_salt, proof, self.timeout):
                can_initiate_tunnels = True
                auth_mode = "super"
                auth_secret_used = self.super_auth_secret
                assigned_auth_secret = uuid.uuid4().hex
                try:
                    with self.lock:
                        self.client_connect_secrets[name] = assigned_auth_secret
                        self._persist_client_connect_secrets()
                except Exception:
                    framed.send_json({"type": "auth_fail", "reason": "专属连接密钥生成失败", "code": "assign_secret_failed"})
                    raise
            elif self.server_secret and verify_slow_proof(self.server_secret, salt, timestamp, proof_salt, proof, self.timeout):
                auth_mode = "inbound_only"
                auth_secret_used = self.server_secret
            else:
                reason = "密钥错误"
                framed.send_json({"type": "auth_fail", "reason": reason, "code": "invalid_auth_secret"})
                raise PermissionError(f"auth failed for {name}")
            client_public_key = hello.get("client_public_key", "").encode("utf-8")
            session_key = generate_session_key()
            server_salt = random_salt()
            server_timestamp = int(time.time())
            server_proof_salt = generate_password_salt()
            framed.send_json({"type": "auth_ok", "server_public_key": self.public_key.decode("utf-8"), "encrypted_session_key": base64.b64encode(rsa_encrypt(client_public_key, session_key)).decode("ascii"), "tunnel_permission": "full" if can_initiate_tunnels else "inbound_only", "assigned_auth_secret": assigned_auth_secret, "server_salt": server_salt, "server_timestamp": server_timestamp, "server_proof_salt": server_proof_salt, "server_proof": build_slow_proof(auth_secret_used, server_salt, server_timestamp, server_proof_salt)})
            channel = SecureChannel(framed, SessionCipher(session_key))
            session = ClientSession(name=name, socket=client_sock, address=address, channel=channel, public_key=client_public_key, last_seen=time.time(), can_initiate_tunnels=can_initiate_tunnels, auth_mode=auth_mode)
            with self.lock:
                old = self.clients.get(name)
                self.clients[name] = session
            if old and old.socket is not client_sock:
                self._close_task_links(old.socket)
                try:
                    old.channel.send({"type": "session_replaced", "reason": "same client logged in elsewhere"})
                except Exception:
                    pass
                try:
                    old.socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    old.socket.close()
                except OSError:
                    pass
                self.logger.info("client %s session replaced by %s:%s", name, address[0], address[1])
            session_name = name
            self.logger.info("client %s authenticated from %s:%s mode=%s assigned=%s", name, address[0], address[1], auth_mode, bool(assigned_auth_secret))
            while True:
                message = channel.recv()
                session.last_seen = time.time()
                self._dispatch(session, message)
        except Exception as exc:
            self.logger.exception("client worker error from %s: %s", address, exc)
        finally:
            if session_name and client_sock is not None:
                self._remove_client(session_name, client_sock)
            try:
                if client_sock is not None:
                    client_sock.close()
                else:
                    raw_sock.close()
            except OSError:
                pass

    def _remove_client(self, client_name: str, client_sock: socket.socket) -> None:
        self._close_task_links(client_sock)
        peers_to_notify: list[tuple[str, dict[str, Any]]] = []
        with self.lock:
            current = self.clients.get(client_name)
            if current is not None and current.socket is not client_sock:
                return
            if current and current.socket is client_sock:
                self.clients.pop(client_name, None)
            pending_ids = [rid for rid, item in self.pending_tunnels.items() if item["requester"] == client_name or item["target"] == client_name]
            tunnel_ids = [tid for tid, item in self.tunnels.items() if client_name in (item["a"], item["b"])]
            stream_ids = [sid for sid, item in self.streams.items() if client_name in (item["from"], item["to"])]
            for rid in pending_ids:
                pending = self.pending_tunnels.pop(rid, None)
                if not pending:
                    continue
                other = pending["target"] if pending["requester"] == client_name else pending["requester"]
                peers_to_notify.append((other, {"type": "tunnel_denied", "request_id": rid, "reason": f"client {client_name} disconnected"}))
            for tid in tunnel_ids:
                tunnel = self.tunnels.pop(tid, None)
                if not tunnel:
                    continue
                other = tunnel["b"] if tunnel["a"] == client_name else tunnel["a"]
                peers_to_notify.append((other, {"type": "tunnel_closed", "tunnel_id": tid, "reason": f"client {client_name} disconnected"}))
            for sid in stream_ids:
                stream = self.streams.pop(sid, None)
                if not stream:
                    continue
                other = stream["to"] if stream["from"] == client_name else stream["from"]
                peers_to_notify.append((other, {"type": "stream_error", "stream_id": sid, "tunnel_id": stream["tunnel_id"], "reason": f"client {client_name} disconnected"}))
        for peer, payload in peers_to_notify:
            self._safe_send(peer, payload)

    def _safe_send(self, client_name: str, payload: dict[str, Any]) -> None:
        try:
            self._send_to(client_name, payload)
        except Exception:
            pass

    def _send_to(self, client_name: str, payload: dict[str, Any]) -> None:
        with self.lock:
            session = self.clients.get(client_name)
        if not session:
            raise ConnectionError(f"client {client_name} offline")
        try:
            session.channel.send(payload)
        except Exception:
            self._remove_client(client_name, session.socket)
            try:
                session.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                session.socket.close()
            except OSError:
                pass
            raise

    def _dispatch(self, session: ClientSession, message: dict[str, Any]) -> None:
        msg_type = message.get("type")
        if msg_type == "task_link":
            self._relay_task_link(session, message)
            return
        if msg_type == "ping":
            session.channel.send({"type": "pong"})
            return
        if msg_type == "list_clients":
            self._handle_list_clients(session)
            return
        if msg_type == "open_tunnel_request":
            self._handle_open_tunnel_request(session, message)
            return
        if msg_type == "tunnel_auth_response":
            self._handle_tunnel_auth_response(session, message)
            return
        if msg_type == "start_stream":
            self._handle_start_stream(session, message)
            return
        if msg_type in {"stream_ready", "stream_chunk", "stream_ack", "stream_end", "stream_error"}:
            self._forward_stream_message(session, message)
            return
        if msg_type == "close_tunnel":
            self._handle_close_tunnel(session, message)
            return
        session.channel.send({"type": "error", "message": f"unsupported type {msg_type}"})

    def _send_task_link(self, session: ClientSession, message: dict[str, Any]) -> None:
        try:
            session.channel.send(message)
        except OSError:
            try:
                session.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _close_task_links(self, sock: socket.socket) -> None:
        with self.lock:
            closed = [
                (link, b if a.socket is sock else a)
                for link, (a, b) in self.task_links.items()
                if a.socket is sock or b.socket is sock
            ]
            for link, _ in closed:
                self.task_links.pop(link)
        for link, peer in closed:
            self._send_task_link(peer, {"type": "task_link", "link": link, "event": "close", "reason": "任务对端已断线"})

    def _relay_task_link(self, session: ClientSession, message: dict[str, Any]) -> None:
        link = message.get("link")
        event = message.get("event")
        if not isinstance(link, str) or len(link) != 32 or any(c not in "0123456789abcdef" for c in link):
            return
        if event not in ("open", "data", "close"):
            return
        if event != "close" and not isinstance(message.get("data"), dict):
            return
        reason = ""
        with self.lock:
            if self.clients.get(session.name) is not session:
                return
            if event == "open":
                name = message.get("target")
                peer = self.clients.get(name) if isinstance(name, str) else None
                if not session.can_initiate_tunnels:
                    reason = "权限受限：当前登录密钥仅允许接收任务"
                elif peer is None or peer is session:
                    reason = "目标客户端不可用"
                elif link in self.task_links:
                    reason = "任务连接标识重复"
                else:
                    self.task_links[link] = (session, peer)
            else:
                pair = self.task_links.get(link)
                if pair is None or (session is not pair[0] and session is not pair[1]):
                    return
                peer = pair[1] if session is pair[0] else pair[0]
                if event == "close":
                    del self.task_links[link]
        if reason:
            self._send_task_link(session, {"type": "task_link", "link": link, "event": "close", "reason": reason})
        elif peer is not None:
            outbound = {"type": "task_link", "link": link, "event": event, "peer": session.name}
            if event != "close":
                outbound["data"] = message["data"]
            else:
                outbound["reason"] = str(message.get("reason", ""))[:512]
            self._send_task_link(peer, outbound)

    def _handle_list_clients(self, session: ClientSession) -> None:
        with self.lock:
            all_names = sorted(set(self.client_connect_secrets.keys()) | set(self.clients.keys()))
            online = set(self.clients.keys())
        session.channel.send({"type": "clients_list", "clients": [{"name": name, "online": name in online} for name in all_names if name != session.name]})

    def _handle_open_tunnel_request(self, session: ClientSession, message: dict[str, Any]) -> None:
        request_id = str(message.get("request_id") or uuid.uuid4().hex)
        target = str(message.get("target_name", "")).strip()
        target_port = int(message.get("target_port", 0))
        if not session.can_initiate_tunnels:
            session.channel.send({"type": "tunnel_denied", "request_id": request_id, "reason": "权限受限：当前登录密钥仅允许被转发，不能发起转发"})
            return
        if target == session.name:
            session.channel.send({"type": "tunnel_denied", "request_id": request_id, "reason": "不能转发到自己"})
            return
        with self.lock:
            if target not in self.clients:
                session.channel.send({"type": "tunnel_denied", "request_id": request_id, "reason": "目标客户端不在线"})
                return
            self.pending_tunnels[request_id] = {"requester": session.name, "target": target, "target_port": target_port, "listen_port": int(message.get("listen_port", 0))}
        self._safe_send(target, {"type": "tunnel_auth_request", "request_id": request_id, "requester": session.name, "target_port": target_port, "salt": message.get("salt"), "timestamp": message.get("timestamp"), "proof_salt": message.get("proof_salt"), "proof": message.get("proof")})

    def _handle_tunnel_auth_response(self, session: ClientSession, message: dict[str, Any]) -> None:
        request_id = str(message.get("request_id", ""))
        with self.lock:
            pending = self.pending_tunnels.pop(request_id, None)
        if not pending:
            return
        requester = pending["requester"]
        if session.name != pending["target"]:
            return
        if not message.get("accepted"):
            self._safe_send(requester, {"type": "tunnel_denied", "request_id": request_id, "reason": message.get("reason", "denied")})
            return
        tunnel_id = uuid.uuid4().hex
        with self.lock:
            self.tunnels[tunnel_id] = {"a": requester, "b": pending["target"], "target_port": pending["target_port"], "listen_port": pending["listen_port"]}
        self._safe_send(requester, {"type": "tunnel_opened", "request_id": request_id, "tunnel_id": tunnel_id, "peer": pending["target"], "target_port": pending["target_port"], "listen_port": pending["listen_port"]})
        self._safe_send(pending["target"], {"type": "tunnel_registered", "request_id": request_id, "tunnel_id": tunnel_id, "peer": requester, "target_port": pending["target_port"]})

    def _handle_start_stream(self, session: ClientSession, message: dict[str, Any]) -> None:
        tunnel_id = str(message.get("tunnel_id", ""))
        stream_id = str(message.get("stream_id", ""))
        with self.lock:
            tunnel = self.tunnels.get(tunnel_id)
            if not tunnel:
                session.channel.send({"type": "stream_error", "stream_id": stream_id, "tunnel_id": tunnel_id, "reason": "unknown tunnel"})
                return
            if session.name == tunnel["a"]:
                peer = tunnel["b"]
            elif session.name == tunnel["b"]:
                peer = tunnel["a"]
            else:
                session.channel.send({"type": "stream_error", "stream_id": stream_id, "tunnel_id": tunnel_id, "reason": "forbidden"})
                return
            self.streams[stream_id] = {"tunnel_id": tunnel_id, "from": session.name, "to": peer, "ended": set()}
        self._safe_send(peer, {"type": "incoming_stream", "tunnel_id": tunnel_id, "stream_id": stream_id, "peer": session.name, "target_port": tunnel["target_port"]})

    def _forward_stream_message(self, session: ClientSession, message: dict[str, Any]) -> None:
        stream_id = str(message.get("stream_id", ""))
        with self.lock:
            stream = self.streams.get(stream_id)
            if not stream:
                return
            if session.name == stream["from"]:
                target = stream["to"]
            elif session.name == stream["to"]:
                target = stream["from"]
            else:
                return
            if message.get("type") == "stream_error":
                self.streams.pop(stream_id, None)
            elif message.get("type") == "stream_end":
                ended = stream.setdefault("ended", set())
                ended.add(session.name)
                if len(ended) >= 2:
                    self.streams.pop(stream_id, None)
        self._safe_send(target, message)

    def _handle_close_tunnel(self, session: ClientSession, message: dict[str, Any]) -> None:
        tunnel_id = str(message.get("tunnel_id", ""))
        with self.lock:
            tunnel = self.tunnels.pop(tunnel_id, None)
            stream_records = [(sid, self.streams.pop(sid)) for sid, item in list(self.streams.items()) if item["tunnel_id"] == tunnel_id]
        if not tunnel:
            return
        peer = tunnel["b"] if session.name == tunnel["a"] else tunnel["a"]
        self._safe_send(peer, {"type": "tunnel_closed", "tunnel_id": tunnel_id, "reason": "peer closed"})
        for stream_id, stream in stream_records:
            self._safe_send(stream["from"], {"type": "stream_error", "stream_id": stream_id, "tunnel_id": tunnel_id, "reason": "tunnel closed"})
            self._safe_send(stream["to"], {"type": "stream_error", "stream_id": stream_id, "tunnel_id": tunnel_id, "reason": "tunnel closed"})


if __name__ == "__main__":
    config_file = os.environ.get("TUNNEL_SERVER_CONFIG", str(Path(__file__).resolve().parent / "config.yaml"))
    TunnelServer(config_file).start()









