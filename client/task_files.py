from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import stat
from pathlib import Path

from shared.exceptions import TaskError


BATCH_BYTES = 512 * 1024
SMALL_FILE = 8 * 1024 * 1024
MAX_MANIFEST = 8 * 1024 * 1024


def file_path(value):
    path = Path(value).expanduser()
    return path if path.is_absolute() else Path.home() / path


def digest_file(path, job, count=None):
    digest = hashlib.sha256()
    remaining = count
    with path.open("rb") as source:
        while remaining is None or remaining:
            job.check_stopping()
            data = source.read(BATCH_BYTES if remaining is None else min(remaining, BATCH_BYTES))
            if not data:
                if remaining:
                    raise TaskError(f"文件长度不足：{path}")
                break
            digest.update(data)
            if remaining is not None:
                remaining -= len(data)
    return digest


def link_or_reparse(path):
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def make_manifest(job):
    paths = [file_path(value).resolve(strict=True) for value in job.spec["source_paths"]]
    single = len(paths) == 1 and not paths[0].is_dir()
    entries = []
    sources = {}
    names = set()

    def add(path, relative):
        job.check_stopping()
        if relative in names or link_or_reparse(path):
            raise TaskError(f"源路径重复或包含目录链接：{path}")
        names.add(relative)
        info = path.stat()
        if stat.S_ISDIR(info.st_mode):
            entries.append({"path": relative, "kind": "dir"})
            for child in sorted(path.iterdir()):
                add(child, relative + "/" + child.name)
        elif stat.S_ISREG(info.st_mode):
            digest = digest_file(path, job).hexdigest()
            after = path.stat()
            if (info.st_size, info.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise TaskError(f"读取时源文件发生变化：{path}")
            sources[len(entries)] = path
            entries.append({"path": relative, "kind": "file", "size": info.st_size, "sha256": digest})
        else:
            raise TaskError(f"无法传输此类文件：{path}")

    for path in paths:
        if len(paths) == 1 and path.is_dir():
            for child in sorted(path.iterdir()):
                add(child, child.name)
        else:
            add(path, path.name)
    manifest = {"single": single, "entries": entries}
    if len(json.dumps(manifest, ensure_ascii=False).encode("utf-8")) > MAX_MANIFEST:
        raise TaskError("文件清单超过单次任务上限")
    return manifest, sources


def valid_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def windows_reserved(part):
    name = part.split(".", 1)[0].rstrip(" ").upper()
    return (
        part.endswith((".", " ")) or any(c in '<>"|?*' or ord(c) < 32 for c in part)
        or name in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
        or (len(name) == 4 and name[:3] in {"COM", "LPT"} and name[3] in "123456789\u00b9\u00b2\u00b3")
    )


def sync_dir(path):
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class FileReceiver:
    def __init__(self, job, manifest):
        self.job = job
        self.manifest = manifest
        self.entries = manifest.get("entries")
        self.single = manifest.get("single")
        if not isinstance(self.entries, list) or type(self.single) is not bool:
            raise TaskError("文件清单格式有误")
        if self.single and (len(self.entries) != 1 or not isinstance(self.entries[0], dict) or self.entries[0].get("kind") != "file"):
            raise TaskError("单文件清单有误")
        self.destination = file_path(job.spec["destination"]).resolve()
        self.targets = {}
        self.digests = {}
        self.total = 0
        seen = set()
        for index, entry in enumerate(self.entries):
            if not isinstance(entry, dict) or entry.get("kind") not in ("dir", "file"):
                raise TaskError("未知的文件清单项")
            relative = entry.get("path")
            if not isinstance(relative, str):
                raise TaskError("文件清单路径无效")
            parts = relative.split("/")
            if any(not part or part in (".", "..") or "\\" in part or ":" in part or "\x00" in part for part in parts):
                raise TaskError("文件清单含越界路径")
            if os.name == "nt" and any(windows_reserved(part) for part in parts):
                raise TaskError("文件清单含 Windows 保留名称")
            destination = self.destination if self.single else self.destination.joinpath(*parts)
            key = os.path.normcase(os.fspath(destination))
            if key in seen:
                raise TaskError(f"目标路径重复：{destination}")
            seen.add(key)
            self.targets[index] = destination
            if entry["kind"] == "file":
                if type(entry.get("size")) is not int or entry["size"] < 0 or not valid_digest(entry.get("sha256")):
                    raise TaskError("文件长度或摘要有误")
                self.total += entry["size"]

    def _path(self, index):
        path = self.targets[index]
        base = self.destination.parent if self.single else self.destination
        if path != base:
            parents = [base]
            current = base
            for part in path.relative_to(base).parts:
                current = current / part
                parents.append(current)
        else:
            parents = [base]
        for item in parents:
            if (item.exists() or item.is_symlink()) and link_or_reparse(item):
                raise TaskError(f"目标不能经过目录链接：{item}")
        return path

    def _temporary(self, index):
        path = self._path(index)
        return path.with_name(f".relay-{self.job.uuid}-{index}.part")

    def _file_state(self, index):
        return self.job.record["file_offsets"].setdefault(str(index), {"offset": 0, "sha256": hashlib.sha256().hexdigest(), "complete": False})

    def _persist_progress(self, path=""):
        done = sum(record["offset"] for record in self.job.record["file_offsets"].values())
        self.job.update(bytes_done=done, total_bytes=self.total, current_file=path)

    def prepare(self):
        with self.job.condition:
            self.job.check_stopping()
            self.job.keep_manifest("receive_manifest", self.manifest)
            self.job.record.setdefault("file_offsets", {})
            if not self.single:
                if (self.destination.exists() or self.destination.is_symlink()) and link_or_reparse(self.destination):
                    raise TaskError(f"目标不能经过目录链接：{self.destination}")
                self.destination.mkdir(parents=True, exist_ok=True)
            verified = []
            for index, entry in enumerate(self.entries):
                self.job.check_stopping()
                path = self._path(index)
                if entry["kind"] == "dir":
                    path.mkdir(parents=True, exist_ok=True)
                    continue
                path.parent.mkdir(parents=True, exist_ok=True)
                state = self._file_state(index)
                if path.exists():
                    if state["offset"] != entry["size"] or not (state["complete"] or state.get("verified")):
                        raise TaskError(f"目标文件已存在：{path}")
                    if path.stat().st_size != entry["size"] or digest_file(path, self.job).hexdigest() != entry["sha256"]:
                        raise TaskError(f"已提交的目标文件发生变化：{path}")
                    state["complete"] = True
                    continue
                if state["complete"]:
                    raise TaskError(f"已提交的目标文件已丢失：{path}")
                if state["offset"] == entry["size"]:
                    self._verify_complete(index)
                    verified.append(index)
                elif state["offset"]:
                    self._open_partial(index, state).close()
            self._publish(verified)
            self._persist_progress()
            return {key: state["offset"] for key, state in self.job.record["file_offsets"].items()}

    def _open_partial(self, index, state):
        path = self._temporary(index)
        if path.exists() or path.is_symlink():
            if link_or_reparse(path) or not path.is_file():
                raise TaskError(f"无效的临时文件：{path}")
            if path.stat().st_size < state["offset"]:
                raise TaskError(f"临时文件已损坏：{path}")
            if index not in self.digests:
                digest = digest_file(path, self.job, state["offset"])
                if digest.hexdigest() != state["sha256"]:
                    raise TaskError(f"已确认断点的数据发生变化：{path}")
                self.digests[index] = digest
            stream = path.open("r+b")
            try:
                stream.truncate(state["offset"])
                stream.seek(state["offset"])
            except BaseException:
                stream.close()
                raise
            return stream
        if state["offset"]:
            raise TaskError(f"断点临时文件已丢失：{path}")
        self.digests[index] = hashlib.sha256()
        return path.open("xb")

    def _verify_complete(self, index):
        entry = self.entries[index]
        state = self._file_state(index)
        part = self._temporary(index)
        path = self._path(index)
        if entry["size"] == 0 and not part.exists():
            with part.open("xb") as stream:
                os.fsync(stream.fileno())
            sync_dir(part.parent)
        if not part.is_file() or link_or_reparse(part) or part.stat().st_size != entry["size"]:
            raise TaskError(f"待提交文件的长度无效：{path}")
        digest = self.digests.get(index)
        if digest is None:
            digest = digest_file(part, self.job)
        if digest.hexdigest() != entry["sha256"]:
            raise TaskError(f"完整文件校验失败：{path}")
        state["verified"] = True

    def _publish(self, indexes):
        if not indexes:
            return
        self.job.check_stopping()
        self.job.persist()
        parents = set()
        try:
            for index in indexes:
                self.job.check_stopping()
                part, path = self._temporary(index), self._path(index)
                if os.name == "nt":
                    part.rename(path)
                else:
                    os.link(part, path)
                    part.unlink()
                parents.add(path.parent)
                self._file_state(index)["complete"] = True
                self.digests.pop(index, None)
        finally:
            for parent in parents:
                sync_dir(parent)

    def receive(self, items):
        if not isinstance(items, list) or not 1 <= len(items) <= 128:
            raise TaskError("文件分片批次无效")
        with self.job.condition:
            self.job.check_stopping()
            total = 0
            verified = []
            new_parents = set()
            for data in items:
                self.job.check_stopping()
                if not isinstance(data, dict):
                    raise TaskError("文件分片无效")
                index = data.get("index")
                if type(index) is not int or not 0 <= index < len(self.entries) or self.entries[index]["kind"] != "file":
                    raise TaskError("文件索引有误")
                state = self._file_state(index)
                offset = data.get("offset")
                if type(offset) is not int or offset != state["offset"] or state["complete"]:
                    raise TaskError("文件续传位置不一致")
                try:
                    chunk = base64.b64decode(data.get("data", ""), validate=True)
                except (ValueError, TypeError) as exc:
                    raise TaskError("文件分片无法解码") from exc
                total += len(chunk)
                if not chunk or total > BATCH_BYTES or offset + len(chunk) > self.entries[index]["size"]:
                    raise TaskError("文件分片大小超限")
                if hashlib.sha256(chunk).hexdigest() != data.get("sha256"):
                    raise TaskError("文件分片校验失败")
                with self._open_partial(index, state) as output:
                    output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                if offset == 0:
                    new_parents.add(self._path(index).parent)
                digest = self.digests[index]
                digest.update(chunk)
                state.update(offset=offset + len(chunk), sha256=digest.hexdigest())
                if state["offset"] == self.entries[index]["size"]:
                    self._verify_complete(index)
                    verified.append(index)
            for parent in new_parents:
                sync_dir(parent)
            self._publish(verified)
            self._persist_progress(self.entries[index]["path"])
            return self.job.snapshot()

    def finish(self):
        with self.job.condition:
            self.job.check_stopping()
            if any(not self._file_state(i)["complete"] for i, entry in enumerate(self.entries) if entry["kind"] == "file"):
                raise TaskError("仍有未完成的目标文件")
            self.job.update(state="completed", bytes_done=self.total, total_bytes=self.total, current_file="")
            return self.job.snapshot()


def expected(link, kind, timeout=None):
    message = link.recv(timeout)
    if message.get("type") == "file_error":
        raise TaskError(str(message.get("message", "对端文件传输失败")))
    if message.get("type") != kind:
        raise TaskError("文件传输协议状态不一致")
    return message


def send_files(job, link):
    manifest, sources = make_manifest(job)
    job.keep_manifest("send_manifest", manifest)
    entries = manifest["entries"]
    total = sum(entries[i]["size"] for i in sources)
    link.send({"type": "manifest", "manifest": manifest})
    offsets = expected(link, "offsets").get("offsets", {})
    if not isinstance(offsets, dict):
        raise TaskError("续传偏移格式有误")
    done = 0
    for index in sources:
        offset = offsets.get(str(index), 0)
        if type(offset) is not int or not 0 <= offset <= entries[index]["size"]:
            raise TaskError("续传偏移无效")
        done += offset
    job.update(bytes_done=done, total_bytes=total)
    batch = []
    batch_bytes = 0

    def flush():
        nonlocal batch_bytes
        if not batch:
            return
        job.check_stopping()
        link.send({"type": "batch", "items": batch})
        ack = expected(link, "written", link.manager.runtime.timeout)["task"]
        job.update(bytes_done=ack["bytes_done"], total_bytes=total, current_file=ack["current_file"])
        batch.clear()
        batch_bytes = 0

    for index, path in sources.items():
        entry = entries[index]
        offset = offsets.get(str(index), 0)
        if entry["size"] >= SMALL_FILE:
            flush()
        with path.open("rb") as source:
            source.seek(offset)
            while offset < entry["size"]:
                job.check_stopping()
                if batch_bytes >= BATCH_BYTES or len(batch) >= 128:
                    flush()
                chunk = source.read(min(BATCH_BYTES - batch_bytes, entry["size"] - offset))
                if not chunk:
                    raise TaskError(f"传输时源文件变短：{path}")
                batch.append({
                    "index": index, "offset": offset, "sha256": hashlib.sha256(chunk).hexdigest(),
                    "data": base64.b64encode(chunk).decode("ascii"),
                })
                batch_bytes += len(chunk)
                offset += len(chunk)
            if source.read(1):
                raise TaskError(f"传输时源文件变长：{path}")
        if entry["size"] >= SMALL_FILE:
            flush()
    flush()
    job.check_stopping()
    link.send({"type": "finish"})
    result = expected(link, "file_final")["task"]
    job.update(state="completed", bytes_done=result["bytes_done"], total_bytes=total, current_file="")


def receive_files(job, link):
    manifest = expected(link, "manifest")["manifest"]
    if not isinstance(manifest, dict):
        raise TaskError("文件清单格式有误")
    receiver = FileReceiver(job, manifest)
    link.send({"type": "offsets", "offsets": receiver.prepare()})
    while True:
        job.check_stopping()
        event = link.recv()
        kind = event.get("type")
        if kind == "batch":
            link.send({"type": "written", "task": receiver.receive(event.get("items"))})
        elif kind == "finish":
            link.send({"type": "file_final", "task": receiver.finish()})
            return
        elif kind == "file_error":
            raise TaskError(str(event.get("message", "对端文件传输失败")))
        else:
            raise TaskError("未知文件传输消息")


def transfer_files(job, link, sending):
    try:
        (send_files if sending else receive_files)(job, link)
    except (TaskError, ValueError, TypeError, KeyError, OSError) as exc:
        if isinstance(exc, (ConnectionError, TimeoutError)):
            raise
        with contextlib.suppress(OSError):
            link.send({"type": "file_error", "message": str(exc)})
        raise
