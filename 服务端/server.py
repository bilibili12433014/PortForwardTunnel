from __future__ import annotations

import base64
import os
import socket
import sys
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from shared.config import load_yaml
from shared.crypto import SessionCipher, generate_rsa_pair, generate_session_key, rsa_encrypt, verify_hash
from shared.logging_utils import setup_logger
from shared.protocol import FramedSocket, SecureChannel


@dataclass
class ClientSession:
    name: str
    socket: socket.socket
    address: tuple[str, int]
    channel: SecureChannel
    public_key: bytes


class TunnelServer:
    def __init__(self, config_path: str | Path):
        self.config_path = Path(config_path)
        self.config = load_yaml(self.config_path)
        self.host = self.config.get("server", {}).get("host", "0.0.0.0")
        self.port = int(self.config.get("server", {}).get("port", 4000))
        self.timeout = int(self.config.get("server", {}).get("timeout_seconds", 10))
        self.log_path = ROOT / "服务端" / self.config.get("server", {}).get("log_file", "server.log")
        self.logger = setup_logger("tunnel.server", self.log_path)
        self.client_secrets = {item["name"]: item["secret"] for item in self.config.get("clients", []) if item.get("name") and item.get("secret")}
        self.private_key, self.public_key = self._load_or_create_keys()
        self.clients: dict[str, ClientSession] = {}
        self.pending_tunnels: dict[str, dict[str, Any]] = {}
        self.tunnels: dict[str, dict[str, Any]] = {}
        self.streams: dict[str, dict[str, Any]] = {}
        self.lock = threading.RLock()
        self.server_socket: socket.socket | None = None

    def _load_or_create_keys(self) -> tuple[bytes, bytes]:
        key_dir = ROOT / "服务端" / "keys"
        key_dir.mkdir(parents=True, exist_ok=True)
        private_path = key_dir / "server_private.pem"
        public_path = key_dir / "server_public.pem"
        if private_path.exists() and public_path.exists():
            return private_path.read_bytes(), public_path.read_bytes()
        private_key, public_key = generate_rsa_pair()
        private_path.write_bytes(private_key)
        public_path.write_bytes(public_key)
        return private_key, public_key

    def start(self) -> None:
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(128)
        self.logger.info("server started at %s:%s", self.host, self.port)
        while True:
            client_sock, address = self.server_socket.accept()
            client_sock.settimeout(None)
            threading.Thread(target=self._client_worker, args=(client_sock, address), daemon=True).start()

    def _client_worker(self, client_sock: socket.socket, address: tuple[str, int]) -> None:
        session_name = None
        try:
            framed = FramedSocket(client_sock)
            hello = framed.recv_json()
            if hello.get("type") != "auth_hello":
                raise ValueError("invalid auth hello")
            name = str(hello.get("name", "")).strip()
            salt = str(hello.get("salt", ""))
            timestamp = int(hello.get("timestamp", 0))
            proof = str(hello.get("proof", ""))
            secret = self.client_secrets.get(name)
            if not secret or not verify_hash(secret, salt, timestamp, proof, self.timeout):
                framed.send_json({"type": "auth_fail", "reason": "invalid credentials"})
                raise PermissionError(f"auth failed for {name}")
            client_public_key = hello.get("client_public_key", "").encode("utf-8")
            session_key = generate_session_key()
            framed.send_json(
                {
                    "type": "auth_ok",
                    "server_public_key": self.public_key.decode("utf-8"),
                    "encrypted_session_key": base64.b64encode(rsa_encrypt(client_public_key, session_key)).decode("ascii"),
                }
            )
            channel = SecureChannel(framed, SessionCipher(session_key))
            session = ClientSession(name=name, socket=client_sock, address=address, channel=channel, public_key=client_public_key)
            with self.lock:
                old = self.clients.get(name)
                self.clients[name] = session
                if old and old.socket is not client_sock:
                    try:
                        old.socket.close()
                    except OSError:
                        pass
            session_name = name
            self.logger.info("client %s authenticated from %s:%s", name, address[0], address[1])
            while True:
                message = channel.recv()
                self._dispatch(session, message)
        except Exception as exc:
            self.logger.exception("client worker error from %s: %s", address, exc)
        finally:
            if session_name:
                with self.lock:
                    current = self.clients.get(session_name)
                    if current and current.socket is client_sock:
                        self.clients.pop(session_name, None)
                self._cleanup_client_resources(session_name)
            try:
                client_sock.close()
            except OSError:
                pass

    def _cleanup_client_resources(self, client_name: str) -> None:
        with self.lock:
            pending_ids = [rid for rid, item in self.pending_tunnels.items() if item["requester"] == client_name or item["target"] == client_name]
            tunnel_ids = [tid for tid, item in self.tunnels.items() if client_name in (item["a"], item["b"])]
            stream_ids = [sid for sid, item in self.streams.items() if client_name in (item["from"], item["to"])]
            for rid in pending_ids:
                self.pending_tunnels.pop(rid, None)
            for tid in tunnel_ids:
                self.tunnels.pop(tid, None)
            for sid in stream_ids:
                self.streams.pop(sid, None)

    def _send_to(self, client_name: str, payload: dict[str, Any]) -> None:
        session = self.clients.get(client_name)
        if not session:
            raise ConnectionError(f"client {client_name} offline")
        session.channel.send(payload)

    def _dispatch(self, session: ClientSession, message: dict[str, Any]) -> None:
        msg_type = message.get("type")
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

    def _handle_list_clients(self, session: ClientSession) -> None:
        with self.lock:
            all_names = sorted(self.client_secrets.keys())
            online = set(self.clients.keys())
        session.channel.send({
            "type": "clients_list",
            "clients": [{"name": name, "online": name in online} for name in all_names if name != session.name],
        })

    def _handle_open_tunnel_request(self, session: ClientSession, message: dict[str, Any]) -> None:
        request_id = str(message.get("request_id") or uuid.uuid4().hex)
        target = str(message.get("target_name", "")).strip()
        target_port = int(message.get("target_port", 0))
        if target == session.name:
            session.channel.send({"type": "tunnel_denied", "request_id": request_id, "reason": "cannot target self"})
            return
        with self.lock:
            if target not in self.clients:
                session.channel.send({"type": "tunnel_denied", "request_id": request_id, "reason": "target offline"})
                return
            self.pending_tunnels[request_id] = {
                "requester": session.name,
                "target": target,
                "target_port": target_port,
                "listen_port": int(message.get("listen_port", 0)),
            }
        self._send_to(
            target,
            {
                "type": "tunnel_auth_request",
                "request_id": request_id,
                "requester": session.name,
                "target_port": target_port,
                "salt": message.get("salt"),
                "timestamp": message.get("timestamp"),
                "proof": message.get("proof"),
            },
        )

    def _handle_tunnel_auth_response(self, session: ClientSession, message: dict[str, Any]) -> None:
        request_id = str(message.get("request_id", ""))
        with self.lock:
            pending = self.pending_tunnels.pop(request_id, None)
        if not pending:
            session.channel.send({"type": "error", "message": f"unknown request {request_id}"})
            return
        requester = pending["requester"]
        if session.name != pending["target"]:
            return
        if not message.get("accepted"):
            self._send_to(requester, {"type": "tunnel_denied", "request_id": request_id, "reason": message.get("reason", "denied")})
            return
        tunnel_id = uuid.uuid4().hex
        with self.lock:
            self.tunnels[tunnel_id] = {
                "a": requester,
                "b": pending["target"],
                "target_port": pending["target_port"],
                "listen_port": pending["listen_port"],
            }
        opened_message = {
            "type": "tunnel_opened",
            "request_id": request_id,
            "tunnel_id": tunnel_id,
            "peer": pending["target"],
            "target_port": pending["target_port"],
            "listen_port": pending["listen_port"],
        }
        self._send_to(requester, opened_message)
        self._send_to(
            pending["target"],
            {
                "type": "tunnel_registered",
                "request_id": request_id,
                "tunnel_id": tunnel_id,
                "peer": requester,
                "target_port": pending["target_port"],
            },
        )

    def _handle_start_stream(self, session: ClientSession, message: dict[str, Any]) -> None:
        tunnel_id = str(message.get("tunnel_id", ""))
        stream_id = str(message.get("stream_id", ""))
        with self.lock:
            tunnel = self.tunnels.get(tunnel_id)
            if not tunnel:
                session.channel.send({"type": "stream_error", "stream_id": stream_id, "reason": "unknown tunnel"})
                return
            if session.name == tunnel["a"]:
                peer = tunnel["b"]
            elif session.name == tunnel["b"]:
                peer = tunnel["a"]
            else:
                session.channel.send({"type": "stream_error", "stream_id": stream_id, "reason": "forbidden"})
                return
            self.streams[stream_id] = {"tunnel_id": tunnel_id, "from": session.name, "to": peer}
        self._send_to(
            peer,
            {
                "type": "incoming_stream",
                "tunnel_id": tunnel_id,
                "stream_id": stream_id,
                "peer": session.name,
                "target_port": tunnel["target_port"],
            },
        )

    def _forward_stream_message(self, session: ClientSession, message: dict[str, Any]) -> None:
        stream_id = str(message.get("stream_id", ""))
        with self.lock:
            stream = self.streams.get(stream_id)
        if not stream:
            return
        target = stream["to"] if session.name == stream["from"] else stream["from"]
        if message.get("type") == "stream_end":
            with self.lock:
                self.streams.pop(stream_id, None)
        self._send_to(target, message)

    def _handle_close_tunnel(self, session: ClientSession, message: dict[str, Any]) -> None:
        tunnel_id = str(message.get("tunnel_id", ""))
        with self.lock:
            tunnel = self.tunnels.pop(tunnel_id, None)
        if not tunnel:
            return
        peer = tunnel["b"] if session.name == tunnel["a"] else tunnel["a"]
        if peer in self.clients:
            self._send_to(peer, {"type": "tunnel_closed", "tunnel_id": tunnel_id})


if __name__ == "__main__":
    config_file = os.environ.get("TUNNEL_SERVER_CONFIG", str(ROOT / "服务端" / "config.yaml"))
    TunnelServer(config_file).start()
