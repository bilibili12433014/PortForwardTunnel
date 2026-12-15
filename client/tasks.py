from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from collections import deque

from shared.exceptions import TaskError

from .task_files import sync_dir, transfer_files
from .task_process import start_process


FINAL = {"completed", "failed", "stopped", "interrupted"}
RESERVATION_SECONDS = 600
OUTPUT_BYTES = 4 * 1024 * 1024
IO_WINDOW = 8


def checked_uuid(value):
    try:
        if str(uuid.UUID(value)) == value:
            return value
    except (ValueError, TypeError, AttributeError):
        pass
    raise TaskError("无效的任务 UUID")


def io_options(offset, cols, rows):
    if any(type(value) is not int for value in (offset, cols, rows)) or not (
        0 <= offset and 1 <= cols <= 1000 and 1 <= rows <= 1000
    ):
        raise TaskError("终端尺寸或输出偏移无效")
    return offset, cols, rows


def check_stop(force, stop_input):
    if type(force) is not bool or (
        stop_input is not None
        and (not isinstance(stop_input, str) or len(stop_input.encode("utf-8")) > 16384 or force)
    ):
        raise TaskError("结束输入无效或与强制停止冲突")


def task_spec(payload):
    kind = payload.get("kind")
    if kind == "exec":
        command = payload.get("command")
        mode = payload.get("io_mode", "terminal")
        if not isinstance(command, str) or not command.strip() or "\x00" in command or mode not in ("terminal", "pipe"):
            raise TaskError("命令或 I/O 模式无效")
        return {"kind": kind, "command": command, "io_mode": mode}
    if kind in ("upload", "download"):
        paths = payload.get("source_paths")
        dest = payload.get("destination")
        if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() and "\x00" not in p for p in paths):
            raise TaskError("源路径不能为空")
        if not isinstance(dest, str) or not dest.strip() or "\x00" in dest:
            raise TaskError("目标路径不能为空")
        return {"kind": kind, "source_paths": paths, "destination": dest}
    raise TaskError("未知任务类型")


def proof_key(secret, salt):
    return hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)


def proof(key, parts):
    data = json.dumps(parts, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


class TaskLink:
    def __init__(self, manager, link_id, peer, channel):
        self.manager = manager
        self.id = link_id
        self.peer = peer
        self.channel = channel
        self.condition = threading.Condition()
        self.queue = deque()
        self.io_pending = deque()
        self.io_sequence = 0
        self.closed = False
        self.reason = ""

    def send(self, data):
        if self.closed:
            raise ConnectionError(self.reason)
        self.manager.runtime._send(
            {"type": "task_link", "link": self.id, "event": "data", "data": data},
            expected_channel=self.channel,
        )

    def recv(self, timeout=None):
        with self.condition:
            if not self.condition.wait_for(lambda: self.queue or self.closed, timeout):
                raise TimeoutError("任务请求超时")
            if self.queue:
                return self.queue.popleft()
            raise ConnectionError(self.reason)

    def send_io(self, data):
        with self.condition:
            self.condition.wait_for(lambda: self.closed or len(self.io_pending) < IO_WINDOW)
            if self.closed:
                raise ConnectionError(self.reason)
            sequence = self.io_sequence
            self.io_sequence += 1
            self.io_pending.append(sequence)
        self.send(data | {"io_seq": sequence})

    def ack_io(self, data):
        sequence = data.get("io_seq")
        if type(sequence) is int:
            with contextlib.suppress(OSError):
                self.send({"type": "io_ack", "io_seq": sequence})

    def feed(self, data):
        with self.condition:
            if self.closed:
                return
            if data.get("type") == "io_ack":
                sequence = data.get("io_seq")
                if type(sequence) is int and self.io_pending and self.io_pending[0] == sequence:
                    self.io_pending.popleft()
                    self.condition.notify_all()
                return
            if len(self.queue) < 16:
                self.queue.append(data)
                self.condition.notify_all()
                return
        self.close("任务接收队列已满")

    def close(self, reason="任务连接已关闭", notify=True):
        with self.condition:
            if self.closed:
                return
            self.closed = True
            self.reason = reason
            self.condition.notify_all()
        with self.manager.lock:
            if self.manager.links.get(self.id) is self:
                self.manager.links.pop(self.id)
        if notify:
            with contextlib.suppress(OSError):
                self.manager.runtime._send(
                    {"type": "task_link", "link": self.id, "event": "close", "reason": reason},
                    expected_channel=self.channel,
                )


class Task:
    def __init__(self, path, record):
        self.path = path
        self.record = record
        self.uuid = record["uuid"]
        self.spec = record["spec"]
        self.condition = threading.Condition(threading.RLock())
        self.stop_event = threading.Event()
        self.file_lock = threading.Lock()
        self.input_lock = threading.Lock()
        self.process = None
        self.io_link = None
        self.io_offset = 0
        self.file_link = None
        self.progress_socket = None
        self.worker = None
        self.output = deque()
        self.offset = 0

    def persist(self):
        with self.condition:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            temp = self.path.with_suffix(".tmp")
            with temp.open("w", encoding="utf-8") as fh:
                json.dump(self.record, fh, ensure_ascii=False, separators=(",", ":"))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(temp, self.path)
            sync_dir(self.path.parent)

    def update(self, **fields):
        with self.condition:
            previous = self.record
            if fields.get("state") in FINAL and previous["state"] not in FINAL:
                fields["finished"] = time.time()
            self.record = previous | fields
            try:
                self.persist()
            except OSError:
                self.record = previous
                raise
            self.condition.notify_all()

    def keep_manifest(self, key, manifest):
        with self.condition:
            previous = self.record.get(key)
            if previous is not None and previous != manifest:
                raise TaskError("文件清单已改变，无法继续原任务")
            if previous is None:
                self.update(**{key: manifest})

    def snapshot(self):
        with self.condition:
            result = {"uuid": self.uuid, "kind": self.spec["kind"], "state": self.record["state"]}
            for key in ("reason", "exit_code", "bytes_done", "total_bytes", "current_file"):
                if key in self.record:
                    result[key] = self.record[key]
            if self.spec["kind"] == "exec":
                result["io_mode"] = self.spec["io_mode"]
            return result

    def check_stopping(self):
        if self.stop_event.is_set():
            raise TaskError("任务已停止")

    def output_reader(self, stream, reader):
        with reader:
            try:
                while data := reader.read(16384):
                    with self.condition:
                        while self.io_link and not self.io_link.closed and self.offset + len(data) - self.io_offset > OUTPUT_BYTES:
                            self.condition.wait(1)
                        start = self.offset
                        self.offset += len(data)
                        self.output.append((start, stream, data))
                        while self.output and self.offset - self.output[0][0] > OUTPUT_BYTES:
                            self.output.popleft()
                        self.condition.notify_all()
            except OSError:
                pass

    def start_command(self, cols, rows):
        with self.condition:
            if self.record["state"] != "reserved":
                return
            self.update(state="starting")
            try:
                self.process = start_process(self.spec["command"], self.spec["io_mode"], cols, rows)
            except (OSError, ValueError, AttributeError) as exc:
                self.update(state="failed", reason=f"无法启动目标命令：{exc}")
                return
            proc = self.process
            threading.Thread(target=self.wait_command, args=(proc,), daemon=True).start()
            try:
                self.update(state="running")
            except OSError:
                proc.kill()
                raise

    def wait_command(self, proc):
        readers = [threading.Thread(target=self.output_reader, args=item, daemon=True) for item in proc.streams]
        for reader in readers:
            reader.start()
        try:
            code = proc.wait()
        except OSError as exc:
            with self.condition:
                self.process = None
                if self.record["state"] not in FINAL:
                    self.update(state="failed", reason=str(exc))
            return
        finally:
            with contextlib.suppress(OSError, ValueError):
                proc.stdin.close()
        for reader in readers:
            reader.join()
        with self.condition:
            self.process = None
            if self.record["state"] not in FINAL:
                state = "stopped" if self.stop_event.is_set() else "completed" if code == 0 else "failed"
                self.update(state=state, exit_code=code)

    def command_input(self, link):
        try:
            while not link.closed:
                event = link.recv()
                with self.input_lock:
                    with self.condition:
                        if self.io_link is not link or self.process is None or self.record["state"] in FINAL:
                            return
                        proc = self.process
                    if event.get("type") == "eof":
                        proc.eof()
                        link.ack_io(event)
                        return
                    if event.get("type") != "input":
                        raise TaskError("无效的命令输入消息")
                    data = base64.b64decode(event.get("data", ""), validate=True)
                    if len(data) > 16384:
                        raise TaskError("命令输入分片超限")
                    proc.write(data)
                    link.ack_io(event)
        except (BrokenPipeError, ConnectionError):
            return
        except (TaskError, OSError, ValueError, TypeError) as exc:
            with contextlib.suppress(OSError):
                link.send({"type": "error", "message": str(exc)})
            link.close()

    def serve_command(self, link, offset, cols, rows):
        if link.recv(30).get("type") != "start":
            raise TaskError("需要先接入任务")
        with self.condition:
            if self.record["state"] not in FINAL:
                start = self.output[0][0] if self.output else self.offset
                if not start <= offset <= self.offset:
                    raise TaskError(f"输出偏移不可用，当前最早位置为 {start}")
            previous = self.io_link
            self.io_link = link
            self.io_offset = offset
            self.condition.notify_all()
        if previous is not None:
            previous.close("原命令连接已被接管")
        try:
            self.start_command(cols, rows)
            threading.Thread(target=self.command_input, args=(link,), daemon=True).start()
            while not link.closed:
                with self.condition:
                    if self.io_link is not link:
                        return
                    final = self.record["state"] in FINAL
                    first = self.output[0][0] if self.output else self.offset
                    if offset < first:
                        raise TaskError(f"缓存已过期，当前最早输出位置为 {first}")
                    part = next((item for item in self.output if item[0] + len(item[2]) > offset), None)
                    if part is None and not final:
                        self.condition.wait(1.0)
                        continue
                    if part is None:
                        result = self.snapshot()
                if part is None:
                    link.send({"type": "final", "task": result})
                    return
                start, stream, data = part
                offset_in_frame = max(0, offset - start)
                offset = start + len(data)
                link.send_io({"type": "output", "stream": stream, "data": base64.b64encode(data[offset_in_frame:]).decode("ascii"), "offset": offset})
                with self.condition:
                    if self.io_link is link:
                        self.io_offset = offset
                        self.condition.notify_all()
        finally:
            with self.condition:
                if self.io_link is link:
                    self.io_link = None
                    self.condition.notify_all()

    def stop(self, force, stop_input):
        check_stop(force, stop_input)
        is_file = self.spec["kind"] != "exec"
        if stop_input is not None and (is_file or self.spec["io_mode"] != "pipe"):
            raise TaskError("结束输入只适用于管道模式的命令")
        if is_file:
            self.stop_event.set()
        with self.condition:
            if self.record["state"] in FINAL:
                return self.snapshot()
            self.stop_event.set()
            process, link = self.process, self.file_link
            if process is None and link is None:
                self.update(state="stopped")
                return self.snapshot()
            self.update(state="stopping")
        if link:
            link.close("文件任务已停止")
        if process:
            try:
                if force:
                    process.kill()
                elif process.terminal:
                    process.write(b"\x03")
                elif stop_input is not None:
                    process.write(stop_input.encode("utf-8"))
                else:
                    process.eof()
            except (OSError, ValueError):
                if force:
                    raise
        with self.condition:
            self.condition.wait_for(lambda: self.record["state"] in FINAL, 2.0)
            return self.snapshot()


class TaskManager:
    def __init__(self, runtime):
        self.runtime = runtime
        self.directory = runtime.base_dir / ".task-state"
        self.lock = threading.RLock()
        self.jobs = {}
        self.links = {}
        self.used_links = {}
        for path in self.directory.glob("*.json"):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
                if checked_uuid(record["uuid"]) != path.stem:
                    continue
                job = Task(path, record)
                self.jobs[job.uuid] = job
                if record["state"] in ("running", "starting", "stopping"):
                    if record["state"] == "stopping":
                        job.update(state="stopped")
                    elif job.spec["kind"] == "exec":
                        job.update(state="interrupted", reason="目标客户端已重启")
                    else:
                        job.update(state="waiting", reason="客户端已重启")
            except (OSError, ValueError, TypeError, KeyError, TaskError):
                runtime.logger.exception("failed to load task ledger %s", path.name)

    def maintain(self):
        while not self.runtime.stop_event.wait(30):
            with self.lock:
                jobs = list(self.jobs.values())
            now = time.time()
            for job in jobs:
                with job.condition:
                    if job.record["state"] == "reserved" and now - job.record["created"] > RESERVATION_SECONDS:
                        try:
                            job.update(state="interrupted", reason="预留任务已过期")
                        except OSError:
                            self.runtime.logger.exception("task expiration failed")
                    if (job.record["state"] in FINAL and job.io_link is None
                            and now - job.record.get("finished", job.record["created"]) > 86400):
                        job.output.clear()

    def disconnect(self, reason):
        with self.lock:
            links = list(self.links.values())
        for link in links:
            link.close(reason, notify=False)

    def shutdown(self):
        self.disconnect("客户端已退出")
        with self.lock:
            jobs = list(self.jobs.values())
        for job in jobs:
            with job.condition:
                proc = job.process
                if proc is None:
                    continue
                try:
                    if job.record["state"] not in FINAL and job.record["state"] != "stopping":
                        job.update(state="interrupted", reason="目标客户端已退出")
                except OSError:
                    self.runtime.logger.exception("could not save interrupted command task %s", job.uuid)
                finally:
                    try:
                        proc.kill()
                    except OSError:
                        self.runtime.logger.exception("could not stop command task %s on exit", job.uuid)

    def add(self, task_id, owner, target, spec):
        with self.lock:
            if task_id in self.jobs:
                raise TaskError("任务 UUID 已存在")
            job = Task(self.directory / f"{task_id}.json", {
                "uuid": task_id, "owner": owner, "target": target, "spec": spec,
                "state": "reserved", "created": time.time(),
            })
            job.persist()
            self.jobs[task_id] = job
            return job

    def get(self, task_id, owner, target):
        checked_uuid(task_id)
        with self.lock:
            job = self.jobs.get(task_id)
        if job is None or (job.record["owner"], job.record["target"]) != (owner, target):
            raise TaskError("任务不存在或不属于当前连接")
        with job.condition:
            if job.record["state"] == "reserved" and time.time() - job.record["created"] > RESERVATION_SECONDS:
                job.update(state="interrupted", reason="预留任务已过期")
        return job

    def relay(self, message):
        link_id = message.get("link")
        event = message.get("event")
        if not isinstance(link_id, str):
            return
        with self.lock:
            link = self.links.get(link_id)
            if event == "open" and link is None:
                peer = message.get("peer")
                if not isinstance(peer, str) or not isinstance(message.get("data"), dict):
                    return
                link = TaskLink(self, link_id, peer, self.runtime.channel)
                self.links[link_id] = link
                threading.Thread(target=self.accept, args=(link, message["data"]), daemon=True).start()
                return
        if link is None:
            return
        if event == "close":
            link.close(str(message.get("reason") or "任务对端已断开"), notify=False)
        elif event == "data" and message.get("peer") == link.peer and isinstance(message.get("data"), dict):
            link.feed(message["data"])

    def open(self, remote, secret, request):
        with self.runtime.state_lock:
            channel = self.runtime.channel
            if not self.runtime.connected.is_set() or channel is None:
                raise ConnectionError("尚未连接中继服务端")
            if not self.runtime.can_open_tunnels:
                raise TaskError("当前登录密钥仅允许接收任务")
        if remote == self.runtime.name:
            raise TaskError("目标客户端和本机不能相同")
        link = TaskLink(self, uuid.uuid4().hex, remote, channel)
        timestamp = int(time.time())
        salt = os.urandom(16)
        key = proof_key(secret, salt)
        context = [link.id, self.runtime.name, remote, timestamp, request]
        with self.lock:
            self.links[link.id] = link
        try:
            self.runtime._send({
                "type": "task_link", "link": link.id, "target": remote, "event": "open",
                "data": {"timestamp": timestamp, "salt": base64.b64encode(salt).decode("ascii"),
                         "request": request, "proof": proof(key, ["request", context])},
            }, expected_channel=channel)
            message = link.recv(self.runtime.timeout * 2)
            if message.get("type") == "rejected":
                raise TaskError(str(message.get("message", "目标任务身份校验失败")))
            response = message.get("response", {})
            if not isinstance(response, dict) or not hmac.compare_digest(
                str(message.get("proof", "")), proof(key, ["response", context, response]),
            ):
                raise TaskError("目标任务身份校验失败")
            if not response.get("ok"):
                raise TaskError(response.get("error", "目标任务请求失败"))
            return link, response["task"]
        except BaseException:
            link.close()
            raise

    def call(self, remote, secret, request):
        link, task = self.open(remote, secret, request)
        link.close()
        return task

    def accept(self, link, message):
        try:
            request = message["request"]
            salt = base64.b64decode(message["salt"], validate=True)
            timestamp = message["timestamp"]
            now = time.time()
            if not isinstance(request, dict) or len(salt) != 16 or type(timestamp) is not int or abs(now - timestamp) > self.runtime.timeout:
                raise TaskError("任务配对证明已过期或无效")
            context = [link.id, link.peer, self.runtime.name, timestamp, request]
            key = proof_key(self.runtime.secret, salt)
            if not hmac.compare_digest(str(message.get("proof", "")), proof(key, ["request", context])):
                raise TaskError("目标配对密钥校验失败")
            with self.lock:
                self.used_links = {k: t for k, t in self.used_links.items() if t > now}
                if link.id in self.used_links:
                    raise TaskError("任务配对证明已使用")
                self.used_links[link.id] = now + self.runtime.timeout * 2
        except (ValueError, TypeError, KeyError, TaskError, OSError) as exc:
            with contextlib.suppress(OSError):
                link.send({"type": "rejected", "message": str(exc)})
            link.close()
            return
        try:
            self.serve(link, request, key, context)
        except (ConnectionError, TimeoutError) as exc:
            link.close(str(exc))
        except (ValueError, TypeError, KeyError, TaskError, OSError) as exc:
            with contextlib.suppress(OSError):
                link.send({"type": "error", "message": str(exc)})
            link.close(str(exc))
        finally:
            link.close()

    def serve(self, link, request, key, context):
        def answer(**response):
            link.send({"response": response, "proof": proof(key, ["response", context, response])})

        try:
            task_id = checked_uuid(request.get("uuid"))
            op = request.get("op")
            if op == "create":
                job = self.add(task_id, link.peer, self.runtime.name, task_spec(request["spec"]))
            else:
                job = self.get(task_id, link.peer, self.runtime.name)
            if op == "stop":
                result = job.stop(request.get("force", False), request.get("stop_input"))
            elif op in ("create", "status", "io", "transfer"):
                if op == "io":
                    if job.spec["kind"] != "exec":
                        raise TaskError("文件任务应接入进度通道")
                    io = io_options(request.get("offset"), request.get("cols"), request.get("rows"))
                if op == "transfer" and job.spec["kind"] == "exec":
                    raise TaskError("命令任务不能传输文件")
                result = job.snapshot()
            else:
                raise TaskError("未知的任务操作")
        except (TaskError, ValueError, TypeError, KeyError, OSError) as exc:
            answer(ok=False, error=str(exc))
            return
        answer(ok=True, task=result)
        if op == "io":
            job.serve_command(link, *io)
        elif op == "transfer" and result["state"] not in FINAL:
            self.run_file_link(job, link, job.spec["kind"] == "download")

    def create(self, remote, secret, payload):
        spec = task_spec(payload)
        task_id = str(uuid.uuid4())
        task = self.call(remote, secret, {"op": "create", "uuid": task_id, "spec": spec})
        self.add(task_id, self.runtime.name, remote, spec)
        return task

    def status(self, job, remote, secret):
        remote_task = self.call(remote, secret, {"op": "status", "uuid": job.uuid})
        if job.spec["kind"] != "exec":
            with job.condition:
                local = job.snapshot()
                if remote_task["state"] in FINAL and local["state"] not in FINAL:
                    job.update(**{key: value for key, value in remote_task.items() if key not in ("uuid", "kind")})
                if local["state"] != "reserved":
                    return job.snapshot()
        return remote_task

    def stop(self, job, remote, secret, force, stop_input):
        check_stop(force, stop_input)
        task = self.call(remote, secret, {"op": "stop", "uuid": job.uuid, "force": force, "stop_input": stop_input})
        if job.spec["kind"] != "exec" and task["state"] in ("stopping", "stopped"):
            local = job.stop(force, None)
            task["bytes_done"] = local.get("bytes_done", 0)
            task["total_bytes"] = local.get("total_bytes", 0)
            if local["state"] == "stopping":
                task["state"] = "stopping"
        return task

    def run_file_link(self, job, link, sending):
        with job.condition:
            previous = job.file_link
            job.file_link = link
        if previous is not None:
            previous.close("文件连接已被接管")
        try:
            with job.file_lock:
                job.check_stopping()
                with job.condition:
                    if job.file_link is not link or job.record["state"] in FINAL:
                        return
                    job.update(state="running", reason="")
                transfer_files(job, link, sending)
        except (ConnectionError, TimeoutError) as exc:
            with job.condition:
                if job.file_link is link and job.record["state"] not in FINAL and not job.stop_event.is_set():
                    job.update(state="waiting", reason=str(exc))
            raise
        except (TaskError, ValueError, TypeError, KeyError, OSError) as exc:
            with job.condition:
                if job.file_link is link and job.record["state"] not in FINAL and not job.stop_event.is_set():
                    job.update(state="failed", reason=str(exc))
            raise
        finally:
            with job.condition:
                if job.file_link is link:
                    job.file_link = None
                    if job.stop_event.is_set() and job.record["state"] not in FINAL:
                        job.update(state="stopped")

    def start_transfer(self, job, remote, secret):
        with job.condition:
            if job.record["state"] in FINAL or job.stop_event.is_set() or (job.worker is not None and job.worker.is_alive()):
                return
            job.worker = threading.Thread(target=self.transfer_loop, args=(job, remote, secret), daemon=True)
            job.worker.start()

    def transfer_loop(self, job, remote, secret):
        try:
            while not self.runtime.stop_event.is_set() and not job.stop_event.is_set():
                link = None
                try:
                    with job.condition:
                        if job.record["state"] in FINAL:
                            return
                    link, result = self.open(remote, secret, {"op": "transfer", "uuid": job.uuid})
                    if result["state"] in FINAL:
                        with job.condition:
                            if job.record["state"] not in FINAL:
                                job.update(**{key: value for key, value in result.items() if key not in ("uuid", "kind")})
                        return
                    self.run_file_link(job, link, job.spec["kind"] == "upload")
                    return
                except (ConnectionError, TimeoutError) as exc:
                    with job.condition:
                        if job.record["state"] not in FINAL and not job.stop_event.is_set():
                            job.update(state="waiting", reason=str(exc))
                    job.stop_event.wait(self.runtime.reconnect_interval)
                finally:
                    if link:
                        link.close()
        except (TaskError, ValueError, TypeError, KeyError, OSError) as exc:
            with job.condition:
                if job.record["state"] not in FINAL and not job.stop_event.is_set():
                    job.update(state="failed", reason=str(exc))
            self.runtime.logger.error("file task %s failed: %s", job.uuid, exc)
