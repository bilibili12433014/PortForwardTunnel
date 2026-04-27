from __future__ import annotations

import argparse
import os
import socket
import statistics
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sys

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "client") not in sys.path:
    sys.path.insert(0, str(ROOT / "client"))

from client.runtime import ClientRuntime
from server.server import TunnelServer
from shared.config import save_yaml


def recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        data = sock.recv(size - len(chunks))
        if not data:
            raise ConnectionError("socket closed before full response")
        chunks.extend(data)
    return bytes(chunks)


class EchoService:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.stop_event = threading.Event()
        self.sock: socket.socket | None = None

    def start(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.listen(128)
        threading.Thread(target=self._loop, daemon=True, name="echo-server").start()

    def _loop(self) -> None:
        assert self.sock is not None
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
                threading.Thread(target=self._worker, args=(conn,), daemon=True).start()
            except OSError:
                return

    def _worker(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(10)
            while not self.stop_event.is_set():
                try:
                    data = conn.recv(65535)
                    if not data:
                        return
                    conn.sendall(data)
                except OSError:
                    return

    def stop(self) -> None:
        self.stop_event.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass


def wait_until(label: str, predicate, timeout: float) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return
        time.sleep(0.2)
    raise TimeoutError(f"timeout waiting for {label}")


def write_config(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    save_yaml(path, data)


def build_runtime_config(name: str, server_port: int, auth_secret: str, local_secret: str) -> dict:
    return {
        "server": {
            "host": "127.0.0.1",
            "port": server_port,
            "timeout_seconds": 10,
            "use_socks_proxy": False,
            "auth_secret": auth_secret,
        },
        "client": {
            "name": name,
            "secret": local_secret,
            "forward_host": "127.0.0.1",
            "log_file": f"{name}.log",
            "reconnect_interval_seconds": 1,
            "max_resend_attempts": 3,
            "max_stream_buffer_bytes": 8 * 1024 * 1024,
        },
        "tls": {
            "server_fingerprint": "",
        },
    }


def run_case(local_port: int, payload: bytes, timeout: float, connection_index: int) -> dict:
    start = time.perf_counter()
    sock = socket.create_connection(("127.0.0.1", local_port), timeout=timeout)
    with sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        received = bytearray()
        while len(received) < len(payload):
            chunk = sock.recv(65535)
            if not chunk:
                break
            received.extend(chunk)
    elapsed = time.perf_counter() - start
    if bytes(received) != payload:
        raise ValueError(f"payload mismatch on connection {connection_index}: sent={len(payload)} recv={len(received)}")
    return {"elapsed": elapsed, "bytes": len(payload)}


def benchmark(runtime_a: ClientRuntime, target_name: str, target_secret: str, local_port: int, remote_port: int, connections: int, payload_bytes: int, rounds: int, timeout: float) -> dict:
    save_remote_result = runtime_a.save_remote({"target_name": target_name, "remote_secret": target_secret})
    if not save_remote_result.get("ok"):
        raise RuntimeError(save_remote_result.get("message", "save remote failed"))
    save_pairing_result = runtime_a.save_pairing({"target_name": target_name, "local_port": local_port, "remote_port": remote_port, "auto_connect": True})
    if not save_pairing_result.get("ok"):
        raise RuntimeError(save_pairing_result.get("message", "save pairing failed"))
    connect_result = runtime_a.connect_pairing(target_name, local_port, remote_port)
    if not connect_result.get("ok"):
        raise RuntimeError(connect_result.get("message", "connect pairing failed"))

    def pairing_active() -> bool:
        state = runtime_a.get_state()
        for pairing in state["pairings"]:
            if pairing["target_name"] == target_name and pairing["local_port"] == local_port and pairing["remote_port"] == remote_port:
                return pairing["status"] == "active"
        return False

    wait_until("pairing active", pairing_active, timeout=timeout)

    latencies: list[float] = []
    total_bytes = 0
    started = time.perf_counter()
    for round_index in range(rounds):
        futures = []
        with ThreadPoolExecutor(max_workers=connections) as executor:
            for connection_index in range(connections):
                seed = f"{round_index}:{connection_index}:{uuid.uuid4().hex}".encode("utf-8")
                repeats = max(1, payload_bytes // len(seed) + 1)
                payload = (seed * repeats)[:payload_bytes]
                futures.append(executor.submit(run_case, local_port, payload, timeout, connection_index))
            for future in as_completed(futures, timeout=max(timeout * connections, timeout)):
                result = future.result()
                latencies.append(result["elapsed"])
                total_bytes += result["bytes"]
    total_elapsed = time.perf_counter() - started
    if not latencies:
        raise RuntimeError("no benchmark results collected")
    return {
        "connections": connections,
        "rounds": rounds,
        "payload_bytes": payload_bytes,
        "total_streams": len(latencies),
        "total_bytes": total_bytes,
        "wall_seconds": total_elapsed,
        "avg_latency_ms": round(statistics.mean(latencies) * 1000, 2),
        "p95_latency_ms": round(sorted(latencies)[max(0, int(len(latencies) * 0.95) - 1)] * 1000, 2),
        "max_latency_ms": round(max(latencies) * 1000, 2),
        "throughput_mib_s": round((total_bytes / max(total_elapsed, 0.001)) / (1024 * 1024), 2),
    }


def dump_runtime_state(runtime: ClientRuntime) -> dict:
    state = runtime.get_state()
    with runtime.state_lock:
        stream_ids = list(runtime.streams.keys())
    return {
        "client": state["client"],
        "connected": state["connected"],
        "streams": state["streams"],
        "pairings": state["pairings"],
        "stream_ids": stream_ids,
        "connection_error": state["connection_error"],
        "connection_notice": state["connection_notice"],
    }


def dump_server_state(server: TunnelServer) -> dict:
    with server.lock:
        return {
            "clients": sorted(server.clients.keys()),
            "pending_tunnels": dict(server.pending_tunnels),
            "tunnels": dict(server.tunnels),
            "streams": dict(server.streams),
        }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--connections", type=int, default=24)
    parser.add_argument("--payload-bytes", type=int, default=131072)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--server-port", type=int, default=4400)
    parser.add_argument("--local-port", type=int, default=19081)
    parser.add_argument("--remote-port", type=int, default=19080)
    args = parser.parse_args()

    run_id = uuid.uuid4().hex[:8]
    requester_name = f"bench-a-{run_id}"
    target_name = f"bench-b-{run_id}"
    server_secret = f"server-secret-{run_id}"
    requester_server_auth = f"connect-{run_id}"
    target_client_secret = f"target-secret-{run_id}"

    workspace_temp = ROOT / ".tmp-pressure"
    run_dir = workspace_temp / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    server_config = run_dir / "server" / "config.yaml"
    client_a_config = run_dir / "client_a" / "config.yaml"
    client_b_config = run_dir / "client_b" / "config.yaml"

    write_config(
        server_config,
        {
            "server": {
                "host": "127.0.0.1",
                "port": args.server_port,
                "timeout_seconds": 10,
                "log_file": "server.log",
                "super_auth_secret": "",
            },
            "auth": {
                "server_secret": server_secret,
            },
            "tls": {
                "cert_file": "keys/server_cert.pem",
                "key_file": "keys/server_tls_key.pem",
            },
            "clients": [
                {requester_name: requester_server_auth},
            ],
        },
    )
    write_config(client_a_config, build_runtime_config(requester_name, args.server_port, requester_server_auth, f"client-secret-{run_id}-a"))
    write_config(client_b_config, build_runtime_config(target_name, args.server_port, server_secret, target_client_secret))

    echo_service = EchoService("127.0.0.1", args.remote_port)
    echo_service.start()

    server = TunnelServer(server_config)
    threading.Thread(target=server.start, daemon=True, name="pressure-server").start()

    runtime_b = ClientRuntime(client_b_config)
    runtime_b.start(with_control=False)
    runtime_a = ClientRuntime(client_a_config)
    runtime_a.start(with_control=False)

    wait_until("requester connected", lambda: runtime_a.get_state()["connected"], timeout=args.timeout)
    wait_until("target connected", lambda: runtime_b.get_state()["connected"], timeout=args.timeout)

    try:
        result = benchmark(
            runtime_a=runtime_a,
            target_name=target_name,
            target_secret=target_client_secret,
            local_port=args.local_port,
            remote_port=args.remote_port,
            connections=args.connections,
            payload_bytes=args.payload_bytes,
            rounds=args.rounds,
            timeout=args.timeout,
        )

        print("pressure test passed")
        print(f"artifacts: {run_dir}")
        for key, value in result.items():
            print(f"{key}: {value}")
    except Exception:
        print("pressure test failed")
        print(f"artifacts: {run_dir}")
        print(f"requester_state: {dump_runtime_state(runtime_a)}")
        print(f"target_state: {dump_runtime_state(runtime_b)}")
        print(f"server_state: {dump_server_state(server)}")
        raise
    finally:
        runtime_a.stop_event.set()
        runtime_b.stop_event.set()
        runtime_a._handle_connection_loss("pressure test completed")
        runtime_b._handle_connection_loss("pressure test completed")
        echo_service.stop()


if __name__ == "__main__":
    main()
