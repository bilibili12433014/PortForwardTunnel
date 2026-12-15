from __future__ import annotations

import base64
import ipaddress
import os
import queue
import socket
import ssl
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
from shared.crypto import SessionCipher, build_slow_proof, certificate_fingerprint, generate_password_salt, generate_rsa_pair, normalize_fingerprint, random_salt, rsa_decrypt, verify_slow_proof
from shared.logging_utils import setup_logger
from shared.protocol import FramedSocket, SecureChannel

from .task_api import TaskHTTPServer
from .tasks import TaskManager


@dataclass
class RemoteProfile:
    target_name: str
    remote_secret: str


@dataclass
class Pairing:
    target_name: str
    local_port: int
    remote_port: int
    auto_connect: bool = True
    allow_external_access: bool = False
    tunnel_id: str | None = None
    status: str = "idle"
    last_error: str = ""
    desired_active: bool = False
    last_request_id: str | None = None
    reconnect_at: float = 0.0


@dataclass
class StreamState:
    stream_id: str
    tunnel_id: str
    sock: socket.socket
    mode: str
    pending: dict[int, tuple[bytes, float, int]] = field(default_factory=dict)
    seen: set[int] = field(default_factory=set)
    queued: set[int] = field(default_factory=set)
    next_seq: int = 1
    queued_bytes: int = 0
    write_queue: queue.SimpleQueue[tuple[int, bytes] | None] = field(default_factory=queue.SimpleQueue)
    ready: threading.Event = field(default_factory=threading.Event)
    closed: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    eof_sent: bool = False
    eof_received: bool = False
    write_shutdown: bool = False


class RuntimeControlProxy:
    def __init__(self, runtime: "ClientRuntime"):
        self.runtime = runtime

    def get_state(self) -> dict[str, Any]:
        return self.runtime.get_state()

    def list_clients(self) -> dict[str, Any]:
        return self.runtime.fetch_remote_clients()

    def set_task_api(self, enabled: bool) -> dict[str, Any]:
        return self.runtime.set_task_api(enabled)

    def save_remote(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.runtime.save_remote(payload)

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
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind((host, port))
        else:
            path = Path(self.endpoint)
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                path.unlink()
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.bind(str(path))
            os.chmod(path, 0o600)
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
                payload = req.get("payload", {})
                if action == "get_state":
                    framed.send_json({"ok": True, "data": self.runtime.get_state()})
                elif action == "list_clients":
                    framed.send_json({"ok": True, "data": self.runtime.fetch_remote_clients()})
                elif action == "set_task_api" and os.name != "nt":
                    framed.send_json(self.runtime.set_task_api(payload.get("enabled")))
                elif action == "save_remote":
                    framed.send_json(self.runtime.save_remote(payload))
                elif action == "save_pairing":
                    framed.send_json(self.runtime.save_pairing(payload))
                elif action == "delete_pairing":
                    framed.send_json(self.runtime.delete_pairing(payload.get("target_name", ""), int(payload.get("local_port", 0)), int(payload.get("remote_port", 0))))
                elif action == "connect_pairing":
                    framed.send_json(self.runtime.connect_pairing(payload.get("target_name", ""), int(payload.get("local_port", 0)), int(payload.get("remote_port", 0))))
                elif action == "disconnect_pairing":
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

    def set_task_api(self, enabled: bool) -> dict[str, Any]:
        return self._request("set_task_api", {"enabled": enabled})

    def save_remote(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("save_remote", payload)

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
        self.config_path = Path(config_path).resolve()
        self.base_dir = self.config_path.parent
        self.config = load_yaml(self.config_path)
        self.server_host = self.config.get("server", {}).get("host", "127.0.0.1")
        self.server_port = int(self.config.get("server", {}).get("port", 4000))
        self.timeout = int(self.config.get("server", {}).get("timeout_seconds", 10))
        self.heartbeat_interval = max(1.0, float(self.config.get("client", {}).get("heartbeat_interval_seconds", 5)))
        self.heartbeat_timeout = max(self.heartbeat_interval * 2, float(self.config.get("client", {}).get("heartbeat_timeout_seconds", max(self.timeout * 2, self.heartbeat_interval * 3))))
        self.reconnect_interval = int(self.config.get("client", {}).get("reconnect_interval_seconds", 5))
        self.max_resend_attempts = int(self.config.get("client", {}).get("max_resend_attempts", 3))
        self.max_stream_buffer_bytes = int(self.config.get("client", {}).get("max_stream_buffer_bytes", 4 * 1024 * 1024))
        self.name = self.config.get("client", {}).get("name", "node-a")
        self.secret = self.config.get("client", {}).get("secret", "change-me")
        self.server_secret = self.config.get("server", {}).get("auth_secret", "")
        self.server_fingerprint = normalize_fingerprint(str(self.config.get("tls", {}).get("server_fingerprint", "")).strip())
        proxy = self.config.get("server", {}).get("socks_proxy", "localhost:10808")
        self.proxy_host, self.proxy_port = proxy.split(":", 1) if ":" in str(proxy) else ("", "")
        self.use_proxy = bool(self.config.get("server", {}).get("use_socks_proxy", False))
        self.forward_host = self.config.get("client", {}).get("forward_host", "127.0.0.1")
        self.log_path = self.base_dir / self.config.get("client", {}).get("log_file", "client.log")
        self.logger = setup_logger(f"tunnel.client.{self.name}", self.log_path, enable_console=False)
        self.control_endpoint = self._build_control_endpoint()
        self.tls_context = self._build_client_tls_context()
        self.private_key, self.public_key = self._load_or_create_keys()
        self.stop_event = threading.Event()
        self.connected = threading.Event()
        self.channel: SecureChannel | None = None
        self.state_lock = threading.RLock()
        self.connection_generation = 0
        self.remote_profiles = self._load_remote_profiles()
        self.pairings = self._load_pairings()
        self.remote_clients: list[dict[str, Any]] = []
        self.listeners: dict[str, socket.socket] = {}
        self.streams: dict[str, StreamState] = {}
        self.pending_requests: dict[str, str] = {}
        self.message_queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self.control_server = ControlServer(self)
        self.exit_reason = ""
        self.connection_error = ""
        self.connection_notice = ""
        self.can_open_tunnels = False
        self.remote_clients_refreshing = threading.Event()
        self.remote_clients_requested_at = 0.0
        self.remote_clients_updated_at = 0.0
        self.last_server_message_at = 0.0
        self._local_ip_cache: set[str] | None = None
        task_config = self.config.get("client", {}).get("task_api", {})
        if not isinstance(task_config, dict) or type(task_config.get("enabled", False)) is not bool:
            raise ValueError("client.task_api 必须为映射，enabled 必须为布尔值")
        self.task_api_port = task_config.get("port", 8400)
        if type(self.task_api_port) is not int or not 1 <= self.task_api_port <= 65535:
            raise ValueError("client.task_api.port 必须为 1 到 65535 之间的整数")
        self.task_api: TaskHTTPServer | None = None
        self.task_api_error = ""
        self.task_api_lock = threading.Lock()
        self.tasks = TaskManager(self)

    def _load_remote_profiles(self) -> list[RemoteProfile]:
        remotes: dict[str, RemoteProfile] = {}
        for item in self.config.get("remotes", []):
            target_name = str(item.get("target_name", "")).strip()
            remote_secret = str(item.get("remote_secret", "")).strip()
            if target_name:
                remotes[target_name] = RemoteProfile(target_name=target_name, remote_secret=remote_secret)
        for item in self.config.get("pairings", []):
            target_name = str(item.get("target_name", "")).strip()
            remote_secret = str(item.get("remote_secret", "")).strip()
            if target_name and remote_secret and target_name not in remotes:
                remotes[target_name] = RemoteProfile(target_name=target_name, remote_secret=remote_secret)
        return list(remotes.values())

    def _load_pairings(self) -> list[Pairing]:
        source = self.config.get("forwards")
        if not isinstance(source, list):
            source = self.config.get("pairings", [])
        pairings: list[Pairing] = []
        for item in source:
            target_name = str(item.get("target_name", "")).strip()
            local_port = int(item.get("local_port", 0) or 0)
            remote_port = int(item.get("remote_port", 0) or 0)
            if not target_name or local_port <= 0 or remote_port <= 0:
                continue
            pairing = Pairing(
                target_name=target_name,
                local_port=local_port,
                remote_port=remote_port,
                auto_connect=bool(item.get("auto_connect", True)),
                allow_external_access=bool(item.get("allow_external_access", False)),
            )
            pairing.desired_active = bool(pairing.auto_connect)
            pairings.append(pairing)
        return pairings

    def _find_remote_profile(self, target_name: str) -> RemoteProfile | None:
        for remote in self.remote_profiles:
            if remote.target_name == target_name:
                return remote
        return None

    def _remote_secret_for_target(self, target_name: str) -> str:
        remote = self._find_remote_profile(target_name)
        return remote.remote_secret if remote else ""

    def _build_client_tls_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    def _store_server_fingerprint(self, fingerprint: str) -> None:
        normalized = normalize_fingerprint(fingerprint)
        if not normalized:
            raise ssl.SSLError("invalid server fingerprint")
        with self.state_lock:
            self.server_fingerprint = normalized
            tls_config = self.config.setdefault("tls", {})
            tls_config["server_fingerprint"] = fingerprint
            save_yaml(self.config_path, self.config)
        self.logger.info("stored server TLS fingerprint %s", fingerprint)

    def _inspect_server_certificate(self, tls_sock: ssl.SSLSocket) -> tuple[str, bool]:
        cert_der = tls_sock.getpeercert(binary_form=True)
        if not cert_der:
            raise ssl.SSLError("server did not provide a TLS certificate")
        fingerprint = certificate_fingerprint(cert_der)
        normalized = normalize_fingerprint(fingerprint)
        if not normalized:
            raise ssl.SSLError("invalid server fingerprint")
        if not self.server_fingerprint or self.server_fingerprint == normalized:
            return fingerprint, False
        self.logger.warning("server fingerprint changed from %s to %s; waiting for server auth proof", self.server_fingerprint, normalized)
        return fingerprint, True

    def _verify_server_auth(self, response: dict[str, Any], auth_secret: str) -> None:
        if not verify_slow_proof(
            auth_secret,
            str(response.get("server_salt", "")),
            int(response.get("server_timestamp", 0)),
            str(response.get("server_proof_salt", "")),
            str(response.get("server_proof", "")),
            self.timeout,
        ):
            raise ConnectionError("服务端身份校验失败")

    def _finalize_server_fingerprint(self, fingerprint: str, fingerprint_changed: bool) -> str:
        normalized = normalize_fingerprint(fingerprint)
        if not self.server_fingerprint:
            self._store_server_fingerprint(fingerprint)
            return "已记录当前服务端证书指纹"
        if fingerprint_changed and self.server_fingerprint != normalized:
            self._store_server_fingerprint(fingerprint)
            return "服务端证书指纹已更新"
        return ""

    def _store_assigned_server_secret(self, assigned_auth_secret: str) -> str:
        secret = str(assigned_auth_secret).strip()
        if not secret:
            return ""
        try:
            with self.state_lock:
                self.server_secret = secret
                self.config.setdefault("server", {})["auth_secret"] = secret
                save_yaml(self.config_path, self.config)
            self.logger.info("updated server auth secret for client %s", self.name)
            return "已通过超级密钥注册，客户端专属连接密钥已更新"
        except Exception as exc:
            self.logger.exception("failed to persist assigned server auth secret: %s", exc)
            return f"已收到客户端专属连接密钥，但写入配置失败: {exc}"

    def _build_control_endpoint(self):
        if os.name == "nt":
            return ("127.0.0.1", int(self.config.get("client", {}).get("control_port", 4051)))
        return self.config.get("client", {}).get("control_socket", "/tmp/relay_tunnel_control.sock")

    def _load_or_create_keys(self) -> tuple[bytes, bytes]:
        key_dir = self.base_dir / "keys"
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
        with self.state_lock:
            task_config = self.config.setdefault("client", {}).setdefault("task_api", {})
            if "port" not in task_config:
                task_config.setdefault("enabled", False)
                task_config["port"] = self.task_api_port
                try:
                    save_yaml(self.config_path, self.config)
                except OSError:
                    self.logger.exception("failed to save the default task API port")
        if with_control:
            self.control_server.start()
        threading.Thread(target=self._connection_supervisor, daemon=True, name="server-link").start()
        threading.Thread(target=self._pairing_rebuilder_loop, daemon=True, name="pairing-rebuilder").start()
        threading.Thread(target=self._stream_maintenance_loop, daemon=True, name="stream-maintainer").start()
        threading.Thread(target=self.tasks.maintain, daemon=True, name="task-maintainer").start()
        if task_config.get("enabled") is True:
            self.set_task_api(True, persist=False)

    def run_forever(self) -> None:
        try:
            self.start(with_control=True)
            self.stop_event.wait()
        finally:
            self.shutdown_tasks()

    def set_task_api(self, enabled: bool, *, persist: bool = True) -> dict[str, Any]:
        if type(enabled) is not bool:
            return {"ok": False, "message": "任务 API 开关值无效"}
        with self.task_api_lock:
            server = None
            try:
                if enabled and self.task_api is None:
                    server = TaskHTTPServer(self.tasks, self.task_api_port)
                if persist:
                    with self.state_lock:
                        settings = self.config.setdefault("client", {}).setdefault("task_api", {})
                        previous = settings.get("enabled", False)
                        if enabled != previous:
                            settings["enabled"] = enabled
                            try:
                                save_yaml(self.config_path, self.config)
                            except OSError:
                                settings["enabled"] = previous
                                raise
            except OSError as exc:
                if server:
                    server.server_close()
                self.task_api_error = f"任务 API 设置失败：{exc}"
                self.logger.error("%s", self.task_api_error)
                return {"ok": False, "message": self.task_api_error}
            if server:
                server.start()
                self.task_api = server
            elif not enabled and self.task_api:
                self.task_api.close()
                self.task_api = None
            self.task_api_error = ""
            return {"ok": True, "message": "任务 API 已开启" if enabled else "任务 API 已关闭"}

    def shutdown_tasks(self) -> None:
        self.stop_event.set()
        with self.task_api_lock:
            if self.task_api:
                self.task_api.close()
                self.task_api = None
        self.tasks.shutdown()

    def _make_server_socket(self) -> socket.socket:
        if self.use_proxy and socks is not None:
            sock = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
            sock.set_proxy(socks.SOCKS5, self.proxy_host, int(self.proxy_port))
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._tune_tcp_socket(sock)
        return sock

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

    def _close_channel(self, channel: SecureChannel | None, reason: str) -> bool:
        if channel is None:
            return False
        with self.state_lock:
            if self.channel is not channel:
                return False
            self.connected.clear()
            self.can_open_tunnels = False
            self.channel = None
            self.connection_error = reason
            self.connection_generation += 1
        try:
            channel.framed_socket.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            channel.framed_socket.sock.close()
        except OSError:
            pass
        self.logger.warning("server channel closed: %s", reason)
        return True

    def _connection_supervisor(self) -> None:
        while not self.stop_event.is_set():
            reason = "server disconnected"
            try:
                self._connect_and_loop()
            except Exception as exc:
                reason = str(exc)
                self.logger.exception("connection loop error: %s", exc)
            with self.state_lock:
                if not self.connected.is_set() and self.connection_error:
                    reason = self.connection_error
                self.connection_error = reason
            self._handle_connection_loss(reason)
            if not self.stop_event.is_set():
                time.sleep(self.reconnect_interval)

    def _connect_and_loop(self) -> None:
        raw_sock = self._make_server_socket()
        raw_sock.settimeout(self.timeout)
        raw_sock.connect((self.server_host, self.server_port))
        tls_sock = self.tls_context.wrap_socket(raw_sock, server_hostname=self.server_host)
        presented_fingerprint, fingerprint_changed = self._inspect_server_certificate(tls_sock)
        tls_sock.settimeout(None)
        framed = FramedSocket(tls_sock)
        auth_secret = self.server_secret
        login_salt = random_salt()
        login_timestamp = int(time.time())
        login_proof_salt = generate_password_salt()
        framed.send_json({"type": "auth_hello", "name": self.name, "salt": login_salt, "timestamp": login_timestamp, "proof_salt": login_proof_salt, "proof": build_slow_proof(auth_secret, login_salt, login_timestamp, login_proof_salt), "client_public_key": self.public_key.decode("utf-8")})
        response = framed.recv_json()
        if response.get("type") != "auth_ok":
            raise ConnectionError(str(response.get("reason", "登录失败")))
        self._verify_server_auth(response, auth_secret)
        assigned_auth_secret = str(response.get("assigned_auth_secret", "")).strip()
        notices = []
        fingerprint_notice = self._finalize_server_fingerprint(presented_fingerprint, fingerprint_changed)
        if fingerprint_notice:
            notices.append(fingerprint_notice)
        assigned_notice = self._store_assigned_server_secret(assigned_auth_secret) if assigned_auth_secret else ""
        if assigned_notice:
            notices.append(assigned_notice)
        connection_notice = "；".join(notices)
        session_key = rsa_decrypt(self.private_key, base64.b64decode(response["encrypted_session_key"]))
        with self.state_lock:
            self.channel = SecureChannel(framed, SessionCipher(session_key))
            self.connection_generation += 1
            generation = self.connection_generation
            self.can_open_tunnels = str(response.get("tunnel_permission", "")).strip() == "full"
            self.connection_error = ""
            self.connection_notice = connection_notice
            self.last_server_message_at = time.time()
        self.connected.set()
        self.logger.info("connected to server %s:%s", self.server_host, self.server_port)
        self.request_remote_clients_refresh(force=True)
        self._mark_desired_pairings_pending()
        threading.Thread(target=self._heartbeat_loop, args=(generation,), daemon=True, name=f"heartbeat-{generation}").start()
        while not self.stop_event.is_set():
            self._handle_server_message(self._recv_channel())

    def _recv_channel(self) -> dict[str, Any]:
        with self.state_lock:
            channel = self.channel
        if not channel:
            raise ConnectionError("server offline")
        message = channel.recv()
        with self.state_lock:
            if self.channel is channel:
                self.last_server_message_at = time.time()
        return message

    def _send(self, payload: dict[str, Any], *, expected_channel: SecureChannel | None = None) -> None:
        with self.state_lock:
            channel = self.channel
        if not channel or (expected_channel is not None and channel is not expected_channel):
            raise ConnectionError("server offline")
        try:
            channel.send(payload)
        except Exception as exc:
            self._close_channel(channel, f"服务端发送失败: {exc}")
            raise

    def _heartbeat_loop(self, generation: int) -> None:
        while self.connected.is_set() and not self.stop_event.is_set():
            with self.state_lock:
                if generation != self.connection_generation:
                    return
                channel = self.channel
                last_seen = self.last_server_message_at
            if not channel:
                return
            now = time.time()
            if last_seen and now - last_seen > self.heartbeat_timeout:
                self._close_channel(channel, f"服务端心跳超时（{int(now - last_seen)} 秒未响应）")
                return
            try:
                self._send({"type": "ping"})
            except Exception:
                return
            self.stop_event.wait(self.heartbeat_interval)
    def _pairing_key(self, target_name: str, local_port: int, remote_port: int) -> str:
        return f"{target_name}:{local_port}:{remote_port}"

    def _find_pairing(self, target_name: str, local_port: int, remote_port: int) -> Pairing | None:
        for pairing in self.pairings:
            if pairing.target_name == target_name and pairing.local_port == local_port and pairing.remote_port == remote_port:
                return pairing
        return None

    def _find_pairing_by_tunnel(self, tunnel_id: str) -> Pairing | None:
        for pairing in self.pairings:
            if pairing.tunnel_id == tunnel_id:
                return pairing
        return None

    def _get_stream(self, stream_id: str) -> StreamState | None:
        with self.state_lock:
            return self.streams.get(stream_id)

    def _stream_can_close_unlocked(self, stream: StreamState) -> bool:
        return stream.eof_sent and stream.eof_received and not stream.pending and not stream.queued and stream.queued_bytes == 0

    def _maybe_shutdown_stream_write(self, stream: StreamState) -> None:
        with stream.lock:
            if stream.write_shutdown or not stream.eof_received or stream.queued or stream.queued_bytes:
                return
            stream.write_shutdown = True
        try:
            stream.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _normalize_client_ip(self, address: str) -> str:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return address
        if getattr(ip, "ipv4_mapped", None):
            return str(ip.ipv4_mapped)
        return str(ip)

    def _load_local_ip_cache(self) -> set[str]:
        addresses = {"127.0.0.1", "::1"}
        hostnames = {socket.gethostname(), socket.getfqdn(), "localhost"}
        for host in hostnames:
            if not host:
                continue
            try:
                infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            except OSError:
                continue
            for info in infos:
                sockaddr = info[4]
                if not sockaddr:
                    continue
                addresses.add(self._normalize_client_ip(str(sockaddr[0])))
            try:
                _, _, aliases = socket.gethostbyname_ex(host)
            except OSError:
                aliases = []
            for alias in aliases:
                addresses.add(self._normalize_client_ip(alias))
        return addresses

    def _local_ip_addresses(self) -> set[str]:
        if self._local_ip_cache is None:
            self._local_ip_cache = self._load_local_ip_cache()
        return self._local_ip_cache

    def _is_allowed_source(self, pairing: Pairing, client_address: tuple[Any, ...]) -> bool:
        if pairing.allow_external_access:
            return True
        if not client_address:
            return False
        host = self._normalize_client_ip(str(client_address[0]))
        if not host:
            return False
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_loopback:
                return True
        except ValueError:
            pass
        return host in self._local_ip_addresses()

    def get_state(self) -> dict[str, Any]:
        self.request_remote_clients_refresh()
        with self.state_lock:
            connected = self.connected.is_set()
            streams = len(self.streams)
            remote_clients = list(self.remote_clients)
            counts: dict[str, int] = {}
            pairings = []
            for pairing in self.pairings:
                counts[pairing.target_name] = counts.get(pairing.target_name, 0) + 1
                pairings.append({"target_name": pairing.target_name, "local_port": pairing.local_port, "remote_port": pairing.remote_port, "auto_connect": pairing.auto_connect, "allow_external_access": pairing.allow_external_access, "tunnel_id": pairing.tunnel_id, "status": pairing.status, "last_error": pairing.last_error, "desired_active": pairing.desired_active, "secret_configured": bool(self._remote_secret_for_target(pairing.target_name))})
            remotes = [{"target_name": remote.target_name, "remote_secret": remote.remote_secret, "secret_configured": bool(remote.remote_secret), "forward_count": counts.get(remote.target_name, 0)} for remote in self.remote_profiles]
            connection_error = self.connection_error
            connection_notice = self.connection_notice
            can_open_tunnels = self.can_open_tunnels
        return {"client": self.name, "connected": connected, "server": f"{self.server_host}:{self.server_port}", "remote_clients": remote_clients, "remotes": remotes, "pairings": pairings, "streams": streams, "exit_reason": self.exit_reason, "connection_error": connection_error, "connection_notice": connection_notice, "can_open_tunnels": can_open_tunnels, "clients_updated_at": self.remote_clients_updated_at, "clients_refreshing": self.remote_clients_refreshing.is_set(), "clients_requested_at": self.remote_clients_requested_at,
                "task_api_enabled": self.task_api is not None, "task_api_port": self.task_api_port, "task_api_error": self.task_api_error}

    def request_remote_clients_refresh(self, force: bool = False) -> None:
        if not self.connected.is_set():
            return
        now = time.time()
        if not force and self.remote_clients_refreshing.is_set() and now - self.remote_clients_requested_at < self.timeout:
            return
        if not force and now - self.remote_clients_requested_at < 1.0:
            return
        self.remote_clients_refreshing.set()
        self.remote_clients_requested_at = now
        try:
            self._send({"type": "list_clients"})
        except Exception:
            self.remote_clients_refreshing.clear()
            self.remote_clients_requested_at = 0.0

    def fetch_remote_clients(self) -> dict[str, Any]:
        self.request_remote_clients_refresh(force=True)
        return {"clients": list(self.remote_clients), "updated_at": self.remote_clients_updated_at}

    def save_remote(self, payload: dict[str, Any]) -> dict[str, Any]:
        target_name = str(payload.get("target_name", "")).strip()
        remote_secret = str(payload.get("remote_secret", "")).strip()
        if not target_name or not remote_secret:
            return {"ok": False, "message": "客户端名称和密钥不能为空"}
        with self.state_lock:
            remote = self._find_remote_profile(target_name)
            if remote:
                remote.remote_secret = remote_secret
            else:
                self.remote_profiles.append(RemoteProfile(target_name=target_name, remote_secret=remote_secret))
        self._persist_config()
        return {"ok": True, "message": "客户端密钥已保存", "target_name": target_name}

    def save_pairing(self, payload: dict[str, Any]) -> dict[str, Any]:
        target_name = str(payload.get("target_name", "")).strip()
        local_port = int(payload.get("local_port", 0) or 0)
        remote_port = int(payload.get("remote_port", 0) or 0)
        auto_connect = bool(payload.get("auto_connect", True))
        allow_external_access = bool(payload.get("allow_external_access", False))
        original_target_name = str(payload.get("original_target_name", "")).strip()
        original_local_port = int(payload.get("original_local_port", 0) or 0)
        original_remote_port = int(payload.get("original_remote_port", 0) or 0)
        editing = bool(payload.get("editing", False))
        if not target_name or local_port <= 0 or remote_port <= 0:
            return {"ok": False, "message": "本地端口和远程端口必须是有效数字"}
        if local_port > 65535 or remote_port > 65535:
            return {"ok": False, "message": "端口必须在 1 到 65535 之间"}
        if not self._remote_secret_for_target(target_name):
            return {"ok": False, "message": "请先保存此客户端密钥"}
        if editing:
            with self.state_lock:
                pairing = self._find_pairing(original_target_name, original_local_port, original_remote_port)
                if not pairing:
                    return {"ok": False, "message": "未找到要更新的转发组"}
                existing = self._find_pairing(target_name, local_port, remote_port)
                if existing and existing is not pairing:
                    return {"ok": False, "message": "该转发组已存在，请选择现有转发组后再修改"}
                should_reconnect = pairing.desired_active
                tunnel_id = pairing.tunnel_id
            if tunnel_id:
                self.disconnect_pairing(original_target_name, original_local_port, original_remote_port)
            with self.state_lock:
                pairing = self._find_pairing(original_target_name, original_local_port, original_remote_port)
                if not pairing:
                    return {"ok": False, "message": "转发组在更新前已被移除"}
                pairing.target_name = target_name
                pairing.local_port = local_port
                pairing.remote_port = remote_port
                pairing.auto_connect = auto_connect
                pairing.allow_external_access = allow_external_access
                pairing.desired_active = should_reconnect or auto_connect
                pairing.tunnel_id = None
                pairing.last_request_id = None
                pairing.last_error = ""
                if pairing.desired_active:
                    if self.connected.is_set() and self.can_open_tunnels:
                        pairing.status = "waiting_reconnect"
                        pairing.reconnect_at = time.time()
                    elif self.connected.is_set():
                        pairing.status = "restricted"
                        pairing.last_error = "权限受限：当前登录密钥仅允许被转发，不能发起转发"
                        pairing.reconnect_at = 0.0
                    else:
                        pairing.status = "offline"
                        pairing.reconnect_at = time.time() + self.reconnect_interval
                else:
                    pairing.status = "saved"
                    pairing.reconnect_at = 0.0
            self._persist_config()
            return {"ok": True, "message": "转发组已更新", "target_name": target_name, "local_port": local_port, "remote_port": remote_port, "created": False, "updated": True}
        pairing = Pairing(target_name=target_name, local_port=local_port, remote_port=remote_port, auto_connect=auto_connect, allow_external_access=allow_external_access)
        with self.state_lock:
            existing = self._find_pairing(pairing.target_name, pairing.local_port, pairing.remote_port)
            if existing:
                return {"ok": False, "message": "该转发组已存在，请从中间列表选择后再修改"}
            pairing.desired_active = pairing.auto_connect
            pairing.status = "saved"
            self.pairings.append(pairing)
        self._persist_config()
        return {"ok": True, "message": "转发组已创建", "target_name": target_name, "local_port": local_port, "remote_port": remote_port, "created": True, "updated": False}

    def delete_pairing(self, target_name: str, local_port: int, remote_port: int) -> dict[str, Any]:
        with self.state_lock:
            pairing = self._find_pairing(target_name, local_port, remote_port)
            if not pairing:
                return {"ok": False, "message": "未找到转发组"}
        self.disconnect_pairing(target_name, local_port, remote_port)
        with self.state_lock:
            self.pairings = [item for item in self.pairings if item is not pairing]
        self._persist_config()
        return {"ok": True, "message": "转发组已删除"}

    def connect_pairing(self, target_name: str, local_port: int, remote_port: int) -> dict[str, Any]:
        with self.state_lock:
            pairing = self._find_pairing(target_name, local_port, remote_port)
            if not pairing:
                return {"ok": False, "message": "未找到转发配置"}
            pairing.desired_active = True
            pairing.reconnect_at = 0.0
            connected = self.connected.is_set()
            can_open_tunnels = self.can_open_tunnels
        if not connected:
            return {"ok": False, "message": self.connection_error or "未连接到服务器"}
        if not can_open_tunnels:
            with self.state_lock:
                pairing.status = "restricted"
                pairing.last_error = "权限受限：当前登录密钥仅允许被转发，不能发起转发"
            return {"ok": False, "message": "权限受限：当前登录密钥仅允许被转发，不能发起转发"}
        try:
            self._open_tunnel(pairing)
            return {"ok": True, "message": "正在连接转发"}
        except Exception as exc:
            with self.state_lock:
                pairing.status = "waiting_reconnect"
                pairing.last_error = str(exc)
                pairing.reconnect_at = time.time() + self.reconnect_interval
            return {"ok": False, "message": str(exc)}

    def disconnect_pairing(self, target_name: str, local_port: int, remote_port: int) -> dict[str, Any]:
        with self.state_lock:
            pairing = self._find_pairing(target_name, local_port, remote_port)
            if not pairing:
                return {"ok": False, "message": "未找到转发组"}
            pairing.desired_active = False
            pairing.reconnect_at = 0.0
            tunnel_id = pairing.tunnel_id
        if tunnel_id:
            try:
                self._send({"type": "close_tunnel", "tunnel_id": tunnel_id})
            except Exception:
                pass
        self._close_listener(pairing)
        with self.state_lock:
            pairing.tunnel_id = None
            pairing.status = "stopped"
            pairing.last_error = ""
            pairing.last_request_id = None
        return {"ok": True, "message": "转发已断开"}

    def _persist_config(self) -> None:
        with self.state_lock:
            self.config["remotes"] = [{"target_name": item.target_name, "remote_secret": item.remote_secret} for item in self.remote_profiles]
            self.config["forwards"] = [{"target_name": item.target_name, "local_port": item.local_port, "remote_port": item.remote_port, "auto_connect": item.auto_connect, "allow_external_access": item.allow_external_access} for item in self.pairings]
            self.config.pop("pairings", None)
            save_yaml(self.config_path, self.config)

    def _mark_desired_pairings_pending(self) -> None:
        with self.state_lock:
            for pairing in self.pairings:
                if pairing.desired_active or pairing.auto_connect:
                    pairing.desired_active = True
                    pairing.tunnel_id = None
                    pairing.last_request_id = None
                    if self.can_open_tunnels:
                        pairing.status = "waiting_reconnect"
                        pairing.last_error = ""
                        pairing.reconnect_at = time.time()
                    else:
                        pairing.status = "restricted"
                        pairing.last_error = "权限受限：当前登录密钥仅允许被转发，不能发起转发"
                        pairing.reconnect_at = 0.0

    def _pairing_rebuilder_loop(self) -> None:
        while not self.stop_event.is_set():
            if not self.connected.is_set():
                time.sleep(1)
                continue
            if not self.can_open_tunnels:
                time.sleep(1)
                continue
            with self.state_lock:
                candidates = [pairing for pairing in self.pairings if pairing.desired_active and not pairing.tunnel_id and pairing.reconnect_at <= time.time()]
            for pairing in candidates:
                try:
                    self._open_tunnel(pairing)
                except Exception as exc:
                    with self.state_lock:
                        pairing.status = "waiting_reconnect"
                        pairing.last_error = str(exc)
                        pairing.reconnect_at = time.time() + self.reconnect_interval
            time.sleep(1)

    def _open_tunnel(self, pairing: Pairing) -> None:
        if not self.connected.is_set():
            raise ConnectionError("server offline")
        request_id = uuid.uuid4().hex
        salt = random_salt()
        timestamp = int(time.time())
        with self.state_lock:
            pairing.status = "authorizing"
            pairing.last_error = ""
            pairing.last_request_id = request_id
            pairing.reconnect_at = time.time() + self.reconnect_interval
            self.pending_requests[request_id] = self._pairing_key(pairing.target_name, pairing.local_port, pairing.remote_port)
        proof_salt = generate_password_salt()
        remote_secret = self._remote_secret_for_target(pairing.target_name)
        if not remote_secret:
            raise ConnectionError("remote secret not configured")
        self._send({"type": "open_tunnel_request", "request_id": request_id, "target_name": pairing.target_name, "target_port": pairing.remote_port, "listen_port": pairing.local_port, "salt": salt, "timestamp": timestamp, "proof_salt": proof_salt, "proof": build_slow_proof(remote_secret, salt, timestamp, proof_salt)})
    def _handle_server_message(self, message: dict[str, Any]) -> None:
        msg_type = message.get("type")
        if msg_type == "task_link":
            self.tasks.relay(message)
            return
        if msg_type == "pong":
            return
        if msg_type == "session_replaced":
            self._handle_session_replaced(str(message.get("reason", "session replaced")))
            return
        if msg_type == "clients_list":
            with self.state_lock:
                self.remote_clients = message.get("clients", [])
                self.remote_clients_updated_at = time.time()
            self.remote_clients_refreshing.clear()
            self.message_queue.put(message)
            return
        if msg_type == "tunnel_auth_request":
            self._handle_tunnel_auth_request(message)
            return
        if msg_type == "tunnel_opened":
            self._handle_tunnel_opened(message)
            return
        if msg_type == "tunnel_registered":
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
        if msg_type == "stream_end":
            self._handle_stream_end(message)
            return
        if msg_type == "stream_error":
            self._handle_stream_error(message)
            return
        if msg_type == "tunnel_closed":
            self._handle_tunnel_closed(message)
            return

    def _handle_tunnel_auth_request(self, message: dict[str, Any]) -> None:
        accepted = verify_slow_proof(self.secret, str(message.get("salt", "")), int(message.get("timestamp", 0)), str(message.get("proof_salt", "")), str(message.get("proof", "")), self.timeout)
        self._send({"type": "tunnel_auth_response", "request_id": message.get("request_id"), "accepted": accepted, "reason": "ok" if accepted else "remote secret mismatch"})

    def _handle_tunnel_opened(self, message: dict[str, Any]) -> None:
        request_id = str(message.get("request_id", ""))
        with self.state_lock:
            pairing_key = self.pending_requests.pop(request_id, None)
        pairing = None
        if pairing_key:
            target_name, local_port, remote_port = pairing_key.split(":", 2)
            pairing = self._find_pairing(target_name, int(local_port), int(remote_port))
        if not pairing:
            pairing = self._find_pairing(message.get("peer", ""), int(message.get("listen_port", 0)), int(message.get("target_port", 0)))
        if not pairing:
            return
        self._close_listener(pairing)
        with self.state_lock:
            pairing.tunnel_id = message.get("tunnel_id")
            pairing.status = "active"
            pairing.last_error = ""
            pairing.last_request_id = None
        self._start_listener(pairing)

    def _handle_tunnel_denied(self, message: dict[str, Any]) -> None:
        request_id = str(message.get("request_id", ""))
        with self.state_lock:
            pairing_key = self.pending_requests.pop(request_id, None)
        if not pairing_key:
            return
        target_name, local_port, remote_port = pairing_key.split(":", 2)
        pairing = self._find_pairing(target_name, int(local_port), int(remote_port))
        if not pairing:
            return
        with self.state_lock:
            pairing.status = "waiting_reconnect" if pairing.desired_active else "denied"
            pairing.last_error = str(message.get("reason", "denied"))
            pairing.last_request_id = None
            pairing.reconnect_at = time.time() + self.reconnect_interval

    def _handle_tunnel_closed(self, message: dict[str, Any]) -> None:
        tunnel_id = str(message.get("tunnel_id", ""))
        pairing = self._find_pairing_by_tunnel(tunnel_id)
        if not pairing:
            return
        self._close_listener(pairing)
        with self.state_lock:
            pairing.tunnel_id = None
            pairing.status = "waiting_reconnect" if pairing.desired_active else "stopped"
            pairing.last_error = str(message.get("reason", "peer closed"))
            pairing.reconnect_at = time.time() + self.reconnect_interval if pairing.desired_active else 0.0
        for stream_id, stream in list(self.streams.items()):
            if stream.tunnel_id == tunnel_id:
                self._close_stream(stream_id, "tunnel closed")

    def _start_listener(self, pairing: Pairing) -> None:
        key = self._pairing_key(pairing.target_name, pairing.local_port, pairing.remote_port)
        with self.state_lock:
            if key in self.listeners:
                return
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", pairing.local_port))
        listener.listen(socket.SOMAXCONN)
        with self.state_lock:
            self.listeners[key] = listener
        threading.Thread(target=self._listener_loop, args=(pairing, listener), daemon=True, name=f"listen-{pairing.local_port}").start()

    def _close_listener(self, pairing: Pairing) -> None:
        key = self._pairing_key(pairing.target_name, pairing.local_port, pairing.remote_port)
        with self.state_lock:
            listener = self.listeners.pop(key, None)
        if listener:
            try:
                listener.close()
            except OSError:
                pass

    def _listener_loop(self, pairing: Pairing, listener: socket.socket) -> None:
        while not self.stop_event.is_set():
            with self.state_lock:
                if not pairing.tunnel_id or pairing.status != "active":
                    return
            try:
                conn, address = listener.accept()
                conn.settimeout(None)
                self._tune_tcp_socket(conn)
                if not self._is_allowed_source(pairing, address):
                    self.logger.info("rejected non-local access for %s:%s on port %s from %s", pairing.target_name, pairing.remote_port, pairing.local_port, address[0] if address else "?")
                    conn.close()
                    continue
                tunnel_id = pairing.tunnel_id
                if not tunnel_id:
                    conn.close()
                    continue
                stream_id = uuid.uuid4().hex
                stream = StreamState(stream_id=stream_id, tunnel_id=tunnel_id, sock=conn, mode="outbound")
                with self.state_lock:
                    self.streams[stream_id] = stream
                threading.Thread(target=self._socket_writer, args=(stream,), daemon=True, name=f"stream-write-{stream_id[:8]}").start()
                self._send({"type": "start_stream", "tunnel_id": tunnel_id, "stream_id": stream_id})
                threading.Thread(target=self._await_stream_ready_then_read, args=(stream,), daemon=True).start()
            except OSError:
                return
            except Exception as exc:
                with self.state_lock:
                    pairing.last_error = str(exc)
                self.logger.exception("listener error on %s", pairing.local_port)
                time.sleep(1)

    def _await_stream_ready_then_read(self, stream: StreamState) -> None:
        if not stream.ready.wait(self.timeout):
            try:
                self._send({"type": "stream_error", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "reason": "ready timeout"})
            except Exception:
                pass
            self._close_stream(stream.stream_id, "ready timeout")
            return
        self._socket_reader(stream)

    def _handle_incoming_stream(self, message: dict[str, Any]) -> None:
        stream_id = str(message.get("stream_id", ""))
        threading.Thread(target=self._open_incoming_stream, args=(message,), daemon=True, name=f"stream-open-{stream_id[:8] or 'unknown'}").start()

    def _open_incoming_stream(self, message: dict[str, Any]) -> None:
        stream_id = str(message.get("stream_id"))
        tunnel_id = str(message.get("tunnel_id"))
        target_port = int(message.get("target_port", 0))
        try:
            local_sock = socket.create_connection((self.forward_host, target_port), timeout=self.timeout)
            local_sock.settimeout(None)
            self._tune_tcp_socket(local_sock)
            stream = StreamState(stream_id=stream_id, tunnel_id=tunnel_id, sock=local_sock, mode="inbound")
            stream.ready.set()
            with self.state_lock:
                self.streams[stream_id] = stream
            self._send({"type": "stream_ready", "stream_id": stream_id, "tunnel_id": tunnel_id})
            threading.Thread(target=self._socket_writer, args=(stream,), daemon=True, name=f"stream-write-{stream_id[:8]}").start()
            threading.Thread(target=self._socket_reader, args=(stream,), daemon=True).start()
        except Exception as exc:
            self._send({"type": "stream_error", "stream_id": stream_id, "tunnel_id": tunnel_id, "reason": str(exc)})

    def _handle_stream_ready(self, message: dict[str, Any]) -> None:
        stream = self._get_stream(str(message.get("stream_id")))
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
                    stream.pending[seq] = (data, time.time(), 0)
                self._send_chunk(stream, seq, data)
        except Exception as exc:
            if not stream.closed.is_set():
                self.logger.exception("stream reader error %s: %s", stream.stream_id, exc)
                try:
                    self._send({"type": "stream_error", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "reason": str(exc)})
                except Exception:
                    pass
                self._close_stream(stream.stream_id, str(exc))
        finally:
            if not stream.closed.is_set():
                self._send_stream_end(stream)
                with stream.lock:
                    should_close = self._stream_can_close_unlocked(stream)
                if should_close:
                    self._close_stream(stream.stream_id, "local eof")

    def _send_chunk(self, stream: StreamState, seq: int, data: bytes) -> None:
        self._send({"type": "stream_chunk", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "seq": seq, "payload": base64.b64encode(data).decode("ascii")})

    def _handle_stream_chunk(self, message: dict[str, Any]) -> None:
        stream = self._get_stream(str(message.get("stream_id")))
        if not stream or stream.closed.is_set():
            return
        seq = int(message.get("seq", 0))
        with stream.lock:
            if seq in stream.seen:
                already_seen = True
                already_queued = False
            elif seq in stream.queued:
                already_seen = False
                already_queued = True
            else:
                already_seen = False
                already_queued = False
        if already_seen:
            self._send({"type": "stream_ack", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "seq": seq})
            return
        if already_queued:
            return
        try:
            data = base64.b64decode(message.get("payload", ""))
        except Exception as exc:
            reason = f"invalid stream payload: {exc}"
            self._send({"type": "stream_error", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "reason": reason})
            self._close_stream(stream.stream_id, reason)
            return
        with stream.lock:
            if stream.queued_bytes + len(data) > self.max_stream_buffer_bytes:
                overflow = True
            else:
                overflow = False
                stream.queued.add(seq)
                stream.queued_bytes += len(data)
        if overflow:
            reason = f"stream buffer overflow ({self.max_stream_buffer_bytes} bytes)"
            self._send({"type": "stream_error", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "reason": reason})
            self._close_stream(stream.stream_id, reason)
            return
        stream.write_queue.put((seq, data))

    def _socket_writer(self, stream: StreamState) -> None:
        try:
            while not stream.closed.is_set():
                item = stream.write_queue.get()
                if item is None:
                    return
                seq, data = item
                stream.sock.sendall(data)
                with stream.lock:
                    stream.queued.discard(seq)
                    stream.queued_bytes = max(0, stream.queued_bytes - len(data))
                    stream.seen.add(seq)
                    if len(stream.seen) > 4096:
                        stream.seen = set(sorted(stream.seen)[-1024:])
                    should_close = self._stream_can_close_unlocked(stream)
                self._maybe_shutdown_stream_write(stream)
                self._send({"type": "stream_ack", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "seq": seq})
                if should_close:
                    self._close_stream(stream.stream_id, "graceful close")
                    return
        except Exception as exc:
            if not stream.closed.is_set():
                self.logger.exception("stream writer error %s: %s", stream.stream_id, exc)
                try:
                    self._send({"type": "stream_error", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "reason": str(exc)})
                except Exception:
                    pass
                self._close_stream(stream.stream_id, str(exc))

    def _handle_stream_ack(self, message: dict[str, Any]) -> None:
        stream = self._get_stream(str(message.get("stream_id")))
        if not stream:
            return
        seq = int(message.get("seq", 0))
        with stream.lock:
            stream.pending.pop(seq, None)
            should_close = self._stream_can_close_unlocked(stream)
        if should_close:
            self._close_stream(stream.stream_id, "graceful close")

    def _handle_stream_end(self, message: dict[str, Any]) -> None:
        stream = self._get_stream(str(message.get("stream_id")))
        if not stream:
            return
        with stream.lock:
            stream.eof_received = True
            should_close = self._stream_can_close_unlocked(stream)
        self._maybe_shutdown_stream_write(stream)
        if should_close:
            self._close_stream(stream.stream_id, "remote eof")

    def _handle_stream_error(self, message: dict[str, Any]) -> None:
        self._close_stream(str(message.get("stream_id")), str(message.get("reason", "stream error")))

    def _send_stream_end(self, stream: StreamState) -> None:
        with stream.lock:
            if stream.eof_sent:
                return
            stream.eof_sent = True
        try:
            self._send({"type": "stream_end", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id})
        except Exception:
            pass

    def _stream_maintenance_loop(self) -> None:
        while not self.stop_event.is_set():
            with self.state_lock:
                streams = list(self.streams.values())
            resend_items: list[tuple[StreamState, int, bytes]] = []
            ack_timeout_ids: set[str] = set()
            graceful_close_ids: set[str] = set()
            now = time.time()
            for stream in streams:
                if stream.closed.is_set():
                    continue
                with stream.lock:
                    should_fail = False
                    for seq, (data, sent_at, attempts) in list(stream.pending.items()):
                        if now - sent_at < self.timeout:
                            continue
                        attempts += 1
                        if attempts > self.max_resend_attempts:
                            should_fail = True
                            break
                        stream.pending[seq] = (data, now, attempts)
                        resend_items.append((stream, seq, data))
                    if should_fail:
                        ack_timeout_ids.add(stream.stream_id)
                    elif self._stream_can_close_unlocked(stream):
                        graceful_close_ids.add(stream.stream_id)
            for stream, seq, data in resend_items:
                if stream.stream_id in ack_timeout_ids or stream.closed.is_set():
                    continue
                try:
                    self._send_chunk(stream, seq, data)
                except Exception:
                    self._close_stream(stream.stream_id, "resend failed")
            for stream_id in ack_timeout_ids:
                stream = self._get_stream(stream_id)
                if not stream or stream.closed.is_set():
                    continue
                try:
                    self._send({"type": "stream_error", "stream_id": stream.stream_id, "tunnel_id": stream.tunnel_id, "reason": "ack timeout"})
                except Exception:
                    pass
                self._close_stream(stream.stream_id, "ack timeout")
            for stream_id in graceful_close_ids:
                self._close_stream(stream_id, "graceful close")
            time.sleep(0.2)

    def _close_stream(self, stream_id: str, reason: str) -> None:
        with self.state_lock:
            stream = self.streams.pop(stream_id, None)
        if not stream:
            return
        stream.closed.set()
        try:
            stream.write_queue.put(None)
        except Exception:
            pass
        try:
            stream.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            stream.sock.close()
        except OSError:
            pass
        self.logger.info("stream %s closed: %s", stream_id, reason)

    def _handle_session_replaced(self, reason: str) -> None:
        self.logger.warning("session replaced: %s", reason)
        self.exit_reason = reason
        self.connection_error = reason
        self.can_open_tunnels = False
        self.stop_event.set()
        self.connected.clear()
        with self.state_lock:
            pairings = list(self.pairings)
            channel = self.channel
            self.channel = None
        if channel is not None:
            try:
                channel.framed_socket.sock.close()
            except OSError:
                pass
        for stream_id in list(self.streams.keys()):
            self._close_stream(stream_id, reason)
        for pairing in pairings:
            self._close_listener(pairing)
            with self.state_lock:
                pairing.tunnel_id = None
                pairing.status = "replaced"
                pairing.last_error = reason
                pairing.last_request_id = None
                pairing.desired_active = False
                pairing.reconnect_at = 0.0

    def _handle_connection_loss(self, reason: str) -> None:
        self.tasks.disconnect(reason)
        if self.stop_event.is_set():
            return
        with self.state_lock:
            self.connected.clear()
            self.can_open_tunnels = False
            channel = self.channel
            self.channel = None
            self.connection_generation += 1
            self.pending_requests.clear()
            self.remote_clients.clear()
            self.remote_clients_updated_at = 0.0
            self.remote_clients_refreshing.clear()
            self.remote_clients_requested_at = 0.0
        if channel is not None:
            try:
                channel.framed_socket.sock.close()
            except OSError:
                pass
        for stream_id in list(self.streams.keys()):
            self._close_stream(stream_id, reason)
        with self.state_lock:
            pairings = list(self.pairings)
        for pairing in pairings:
            self._close_listener(pairing)
            with self.state_lock:
                pairing.tunnel_id = None
                pairing.last_request_id = None
                if pairing.desired_active or pairing.auto_connect:
                    pairing.desired_active = True
                    pairing.status = "waiting_reconnect"
                    pairing.last_error = reason
                    pairing.reconnect_at = time.time() + self.reconnect_interval
                else:
                    pairing.status = "offline"


def build_socket_control(config_path: str | Path):
    config = load_yaml(config_path)
    if os.name == "nt":
        endpoint = ("127.0.0.1", int(config.get("client", {}).get("control_port", 4051)))
    else:
        endpoint = config.get("client", {}).get("control_socket", "/tmp/relay_tunnel_control.sock")
    return SocketControlClient(endpoint)
