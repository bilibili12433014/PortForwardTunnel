from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import http.client
import json
import os
import socket
import struct
import sys
import threading
import uuid


WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_LIMIT = 1024 * 1024


class TaskError(Exception):
    pass


def websocket_accept(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")


class WebSocket:
    def __init__(self, sock, reader, server_side=False):
        self.sock = sock
        self.reader = reader
        self.server_side = server_side
        self.lock = threading.Lock()

    def _read(self, count):
        data = self.reader.read(count)
        if data is None or len(data) != count:
            raise ConnectionError("WebSocket 连接已断开")
        return data

    @staticmethod
    def _mask(data, mask):
        return bytes(value ^ mask[index % 4] for index, value in enumerate(data))

    def _send(self, opcode, body):
        if len(body) > WS_LIMIT:
            raise TaskError("WebSocket 消息过大")
        size = len(body)
        flag = 0 if self.server_side else 128
        if size < 126:
            head = bytes([128 | opcode, flag | size])
        elif size < 65536:
            head = bytes([128 | opcode, flag | 126]) + struct.pack("!H", size)
        else:
            head = bytes([128 | opcode, flag | 127]) + struct.pack("!Q", size)
        if flag:
            mask = os.urandom(4)
            head += mask
            body = self._mask(body, mask)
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
            masked = bool(second & 128)
            size = second & 127
            if first & 112 or masked != self.server_side:
                raise TaskError("无效的 WebSocket 帧")
            if size == 126:
                size = struct.unpack("!H", self._read(2))[0]
            elif size == 127:
                size = struct.unpack("!Q", self._read(8))[0]
            if size > WS_LIMIT or (opcode >= 8 and (not fin or size > 125)):
                raise TaskError("无效的 WebSocket 消息长度")
            mask = self._read(4) if masked else None
            body = self._read(size)
            if mask is not None:
                body = self._mask(body, mask)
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


def auth_headers(args):
    data = json.dumps({"remote": args.remote, "secret": args.secret}, ensure_ascii=True).encode("ascii")
    return {"Authorization": "Pairing " + base64.b64encode(data).decode("ascii")}


def api_request(args, method, path, payload=None):
    headers = auth_headers(args)
    body = None
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    conn = http.client.HTTPConnection("127.0.0.1", args.port, timeout=30)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read(WS_LIMIT + 1)
        if len(data) > WS_LIMIT:
            raise TaskError("任务 API 返回过大的响应")
        result = json.loads(data)
        if response.status >= 400 or not result.get("ok"):
            raise TaskError(result.get("error", "任务 API 请求失败"))
        return result["task"]
    finally:
        conn.close()


@contextlib.contextmanager
def websocket(args, path):
    sock = socket.create_connection(("127.0.0.1", args.port), timeout=30)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    headers = {
        **auth_headers(args),
        "Host": f"127.0.0.1:{args.port}",
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": key,
    }
    head = f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
    with sock:
        sock.sendall(head.encode("ascii"))
        response = http.client.HTTPResponse(sock)
        try:
            response.begin()
            if response.status != 101:
                error = json.loads(response.read(WS_LIMIT)).get("error", "无法接入任务")
                raise TaskError(error)
            if response.getheader("Sec-WebSocket-Accept") != websocket_accept(key):
                raise TaskError("无效的 WebSocket 握手")
            sock.settimeout(None)
            channel = WebSocket(sock, response.fp)
            try:
                yield channel
            finally:
                channel.close()
        finally:
            response.close()


@contextlib.contextmanager
def local_terminal(active):
    if not active or not sys.stdin.isatty():
        yield
        return
    if os.name != "nt":
        import termios
        import tty

        fd = sys.stdin.fileno()
        previous = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            yield
        finally:
            termios.tcsetattr(fd, termios.TCSANOW, previous)
        return
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetConsoleMode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    kernel.SetConsoleMode.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    modes = []
    cp_in = kernel.GetConsoleCP()
    cp_out = kernel.GetConsoleOutputCP()
    try:
        for stream in (sys.stdin, sys.stdout):
            handle = msvcrt.get_osfhandle(stream.fileno())
            previous = wintypes.DWORD()
            if kernel.GetConsoleMode(handle, ctypes.byref(previous)):
                mode = (previous.value & ~7) | 0x200 if stream is sys.stdin else previous.value | 4
                if kernel.SetConsoleMode(handle, mode):
                    modes.append((handle, previous.value))
        kernel.SetConsoleCP(65001)
        kernel.SetConsoleOutputCP(65001)
        yield
    finally:
        for handle, mode in modes:
            kernel.SetConsoleMode(handle, mode)
        if cp_in:
            kernel.SetConsoleCP(cp_in)
        if cp_out:
            kernel.SetConsoleOutputCP(cp_out)


def forward_input(channel, pipe_mode):
    try:
        fd = sys.stdin.fileno()
        console = getattr(sys.stdin.buffer, "raw", None) if os.name == "nt" and sys.stdin.isatty() else None
        while data := console.read(4096) if console is not None else os.read(fd, 4096):
            channel.send({"type": "input", "data": base64.b64encode(data).decode("ascii")})
        if pipe_mode:
            channel.send({"type": "eof"})
    except (OSError, ValueError, TaskError):
        pass


def status_line(event, **values):
    print(json.dumps({"event": event, **values}, ensure_ascii=True), file=sys.stderr, flush=True)


def follow(args, task, cursor):
    command = task["kind"] == "exec"
    kind = "io" if command else "progress"
    task_id = task["uuid"]
    size = os.get_terminal_size() if sys.stdout.isatty() else os.terminal_size((80, 24))
    with websocket(args, f"/tasks/{task_id}/{kind}?offset={cursor[0]}&cols={size.columns}&rows={size.lines}") as channel:
        with local_terminal(command and task.get("io_mode") != "pipe"):
            if command:
                threading.Thread(target=forward_input, args=(channel, task.get("io_mode") == "pipe"), daemon=True).start()
            while True:
                event = channel.recv()
                event_type = event.get("type")
                if event_type == "output":
                    output = sys.stderr.buffer if event["stream"] == "stderr" else sys.stdout.buffer
                    output.write(base64.b64decode(event["data"], validate=True))
                    output.flush()
                    cursor[0] = event["offset"]
                elif event_type == "progress":
                    status_line("progress", **event["task"])
                elif event_type == "final":
                    result = event["task"]
                    status_line("final", **result)
                    code = result.get("exit_code")
                    if command and isinstance(code, int):
                        return code if code >= 0 else 128 - code
                    return 0 if result["state"] == "completed" else 1
                elif event_type == "error":
                    raise TaskError(event.get("message", "任务连接失败"))


def port_number(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("端口须在 1 到 65535 之间")
    return port


def task_uuid(value):
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("无效的任务 UUID") from exc


def build_parser():
    parser = argparse.ArgumentParser(
        description="通过已运行的本机隧道客户端执行命令或双向传输文件。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            '示例: python cli.py --remote node-b --secret "<配对密钥>" exec -- "df -h"\n'
            '断线后: python cli.py --remote node-b --secret "<配对密钥>" attach UUID --from-offset N\n'
            "新任务会先把 UUID 作为 JSON 写到 stderr，再开始交互或显示文件进度。\n"
            "连接错误退出码为 125，若已知 UUID 会同时提供接回所需的输出偏移。命令任务返回目标程序退出码。\n"
            "请先由人工启动本机客户端并开启任务 API。CLI 不读取配置或启动客户端；失败时请人工检查。"
        ),
    )
    parser.add_argument("--remote", required=True, help="目标客户端名称")
    parser.add_argument("--secret", required=True, help="本次调用使用的目标配对密钥")
    parser.add_argument("--port", type=port_number, default=8400, help="本机任务 API 端口，默认 %(default)s")
    sub = parser.add_subparsers(dest="action", required=True)
    execute = sub.add_parser(
        "exec", help="自动提交并交互执行命令",
        description="默认像直接运行目标程序一样交互。Linux 使用 Bash，Windows 使用 PowerShell。命令以目标客户端运行账号执行。",
    )
    execute.add_argument("--io-mode", choices=("terminal", "pipe"), default="terminal", help="默认系统伪终端")
    execute.add_argument("command", help="用单个引号字符串提供完整命令")
    for action, source, dest in (
        ("upload", "本机", "目标端"),
        ("download", "目标端", "本机"),
    ):
        transfer = sub.add_parser(
            action, help=f"从{source}传到{dest}并等待进度",
            description="只提交路径，两端客户端实际读写文件。相对路径以各端运行账号主目录为基准，不覆盖已有文件。",
            epilog=f'示例: python cli.py --remote node-b --secret "<配对密钥>" {action} --source a.txt --source b.txt --dest files',
        )
        transfer.add_argument("--source", action="append", required=True, help=f"{source}路径，可多次指定文件或递归目录")
        transfer.add_argument("--dest", required=True, help=f"{dest}目标路径：单文件填完整文件路径，目录或多源填目标目录")
    attach = sub.add_parser("attach", help="按 UUID 接回原任务")
    attach.add_argument("uuid", type=task_uuid)
    attach.add_argument("--from-offset", type=int, default=0, help="命令输出续接偏移（字节），须仍在目标输出缓存中")
    status = sub.add_parser("status", help="查询任务状态")
    status.add_argument("uuid", type=task_uuid)
    stop = sub.add_parser(
        "stop", help="结束任务，原 UUID 不再启动",
        description="普通停止向伪终端发送 Ctrl+C，管道模式默认关闭命令输入。文件任务停止后保留已写入数据。若仍在停止中，可查询状态或强制停止。",
    )
    stop.add_argument("uuid", type=task_uuid)
    options = stop.add_mutually_exclusive_group()
    options.add_argument("--force", action="store_true", help="强制终止本任务")
    options.add_argument("--stop-input", help="管道模式使用的结束输入")
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    if not args.remote.strip() or not args.secret:
        parser.error("remote 和 secret 不能为空")
    cursor = [getattr(args, "from_offset", 0)]
    if cursor[0] < 0:
        parser.error("from-offset 不能为负数")
    current = getattr(args, "uuid", None)
    creating = args.action in ("exec", "upload", "download")
    try:
        if creating:
            payload = {"kind": args.action}
            if args.action == "exec":
                payload.update(command=args.command, io_mode=args.io_mode)
            else:
                payload.update(source_paths=args.source, destination=args.dest)
            task = api_request(args, "POST", "/tasks", payload)
            current = task["uuid"]
            status_line("created", uuid=current)
        elif args.action == "stop":
            task = api_request(args, "POST", f"/tasks/{current}/stop", {"force": args.force, "stop_input": args.stop_input})
        else:
            task = api_request(args, "GET", f"/tasks/{current}")
        if args.action in ("status", "stop"):
            print(json.dumps(task, ensure_ascii=True))
            return 1 if task["state"] == "stopping" else 0
        return follow(args, task, cursor)
    except (OSError, ValueError, KeyError, TaskError, http.client.HTTPException, KeyboardInterrupt) as exc:
        message = str(exc) or "连接已中断"
        if isinstance(exc, ConnectionRefusedError):
            message = "本机客户端不可达或任务 API 未开启"
        values = {"message": message + "，请人工检查"}
        if current:
            values.update(uuid=current, from_offset=cursor[0], hint="使用 attach 接回原 UUID")
        elif creating:
            values["hint"] = "任务创建未确认"
        status_line("error", **values)
        return 125


if __name__ == "__main__":
    raise SystemExit(main())
