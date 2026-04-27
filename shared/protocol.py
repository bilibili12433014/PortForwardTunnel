from __future__ import annotations

import json
import socket
import struct
import threading
from typing import Any

from shared.crypto import SessionCipher
from shared.exceptions import ProtocolError


def recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        data = sock.recv(size - len(chunks))
        if not data:
            raise ConnectionError("socket closed")
        chunks.extend(data)
    return bytes(chunks)


class FramedSocket:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.lock = threading.Lock()

    def send_json(self, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        frame = struct.pack("!I", len(body)) + body
        with self.lock:
            self.sock.sendall(frame)

    def recv_json(self) -> dict[str, Any]:
        header = recv_exact(self.sock, 4)
        length = struct.unpack("!I", header)[0]
        if length <= 0 or length > 32 * 1024 * 1024:
            raise ProtocolError(f"invalid frame length {length}")
        body = recv_exact(self.sock, length)
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict):
            raise ProtocolError("frame is not a dict")
        return data


class SecureChannel:
    def __init__(self, framed_socket: FramedSocket, cipher: SessionCipher):
        self.framed_socket = framed_socket
        self.cipher = cipher

    def send(self, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        encrypted = self.cipher.encrypt(body)
        self.framed_socket.send_json({"type": "secure", **encrypted})

    def recv(self) -> dict[str, Any]:
        frame = self.framed_socket.recv_json()
        if frame.get("type") != "secure":
            raise ProtocolError("expected secure frame")
        body = self.cipher.decrypt(frame["nonce"], frame["ciphertext"])
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict):
            raise ProtocolError("secure frame is not a dict")
        return data
