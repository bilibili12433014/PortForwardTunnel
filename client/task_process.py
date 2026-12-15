from __future__ import annotations

import base64
import contextlib
import os
import shutil
import signal
import struct
import subprocess
import sys
import threading


def _write_all(stream, data):
    view = memoryview(data)
    while view:
        count = stream.write(view)
        if not count:
            raise BrokenPipeError("command input closed")
        view = view[count:]


class PosixProcess:
    def __init__(self, command, mode, cols, rows):
        self.terminal = mode == "terminal"
        shell = shutil.which("bash") or "/bin/sh"
        if self.terminal:
            import fcntl
            import pty
            import termios

            master, slave = pty.openpty()
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
                env = dict(os.environ)
                if env.get("TERM", "") in ("", "dumb"):
                    env["TERM"] = "xterm-256color"
                self.process = subprocess.Popen(
                    [
                        sys.executable, "-c",
                        "import fcntl, os, sys, termios\n"
                        "fcntl.ioctl(0, termios.TIOCSCTTY, 0)\n"
                        "os.execv(sys.argv[1], sys.argv[1:])",
                        shell, "-c", command,
                    ],
                    stdin=slave, stdout=slave, stderr=slave, start_new_session=True, env=env,
                )
                self.stdin = os.fdopen(os.dup(master), "wb", buffering=0)
                self.streams = [("terminal", os.fdopen(master, "rb", buffering=0))]
            except BaseException:
                os.close(master)
                if hasattr(self, "process"):
                    self.kill()
                    self.process.wait()
                raise
            finally:
                os.close(slave)
        else:
            self.process = subprocess.Popen(
                [shell, "-c", command], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True, bufsize=0,
            )
            self.stdin = self.process.stdin
            self.streams = [("stdout", self.process.stdout), ("stderr", self.process.stderr)]

    def write(self, data):
        _write_all(self.stdin, data)

    def eof(self):
        if self.terminal:
            self.write(b"\x04")
        else:
            self.stdin.close()

    def kill(self):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.process.pid, signal.SIGKILL)

    def wait(self):
        code = self.process.wait()
        self.kill()
        return code


if os.name == "nt":
    import ctypes as c
    import msvcrt
    from ctypes import wintypes as w

    class Coord(c.Structure):
        _fields_ = [("x", c.c_short), ("y", c.c_short)]

    class StartupInfo(c.Structure):
        _fields_ = [
            ("cb", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
            ("x", w.DWORD), ("y", w.DWORD), ("width", w.DWORD), ("height", w.DWORD),
            ("cols", w.DWORD), ("rows", w.DWORD), ("fill", w.DWORD), ("flags", w.DWORD),
            ("show", w.WORD), ("reserved_size", w.WORD), ("reserved_data", c.c_void_p),
            ("stdin", w.HANDLE), ("stdout", w.HANDLE), ("stderr", w.HANDLE),
        ]

    class StartupInfoEx(c.Structure):
        _fields_ = [("startup", StartupInfo), ("attributes", c.c_void_p)]

    class ProcessInfo(c.Structure):
        _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]

    class JobLimits(c.Structure):
        _fields_ = [
            ("process_time", c.c_longlong), ("job_time", c.c_longlong), ("flags", w.DWORD),
            ("min_memory", c.c_size_t), ("max_memory", c.c_size_t), ("max_processes", w.DWORD),
            ("affinity", c.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD),
        ]

    class ExtendedJobLimits(c.Structure):
        _fields_ = [
            ("basic", JobLimits), ("io", c.c_ulonglong * 6),
            ("process_limit", c.c_size_t), ("job_limit", c.c_size_t),
            ("process_peak", c.c_size_t), ("job_peak", c.c_size_t),
        ]

    kernel = c.WinDLL("kernel32", use_last_error=True)

    def _api(name, result, *args):
        fn = getattr(kernel, name)
        fn.argtypes = args
        fn.restype = result
        return fn

    handle_ref = c.POINTER(w.HANDLE)
    create_pipe = _api("CreatePipe", w.BOOL, handle_ref, handle_ref, c.c_void_p, w.DWORD)
    close_handle = _api("CloseHandle", w.BOOL, w.HANDLE)
    inherit_handle = _api("SetHandleInformation", w.BOOL, w.HANDLE, w.DWORD, w.DWORD)
    create_job = _api("CreateJobObjectW", w.HANDLE, c.c_void_p, w.LPCWSTR)
    set_job = _api("SetInformationJobObject", w.BOOL, w.HANDLE, c.c_int, c.c_void_p, w.DWORD)
    assign_job = _api("AssignProcessToJobObject", w.BOOL, w.HANDLE, w.HANDLE)
    kill_job = _api("TerminateJobObject", w.BOOL, w.HANDLE, w.UINT)
    init_attrs = _api("InitializeProcThreadAttributeList", w.BOOL, c.c_void_p, w.DWORD, w.DWORD, c.POINTER(c.c_size_t))
    set_attr = _api("UpdateProcThreadAttribute", w.BOOL, c.c_void_p, w.DWORD, c.c_size_t, c.c_void_p, c.c_size_t, c.c_void_p, c.c_void_p)
    delete_attrs = _api("DeleteProcThreadAttributeList", None, c.c_void_p)
    create_process = _api(
        "CreateProcessW", w.BOOL, w.LPCWSTR, w.LPWSTR, c.c_void_p, c.c_void_p, w.BOOL, w.DWORD,
        c.c_void_p, w.LPCWSTR, c.POINTER(StartupInfoEx), c.POINTER(ProcessInfo),
    )
    resume_thread = _api("ResumeThread", w.DWORD, w.HANDLE)
    kill_process = _api("TerminateProcess", w.BOOL, w.HANDLE, w.UINT)
    wait_process = _api("WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
    exit_code = _api("GetExitCodeProcess", w.BOOL, w.HANDLE, c.POINTER(w.DWORD))

    def _check(ok):
        if not ok:
            raise c.WinError(c.get_last_error())
        return ok

    class WindowsProcess:
        def __init__(self, command, mode, cols, rows):
            self.terminal = mode == "terminal"
            self.console = None
            self.job = None
            self.job_lock = threading.Lock()
            self.process = None
            self.streams = []
            self.stdin = None
            shell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
            if not shell:
                raise FileNotFoundError("PowerShell was not found")
            argv = [shell, "-NoLogo", "-NoProfile", "-OutputFormat", "Text",
                    "-EncodedCommand", base64.b64encode(command.encode("utf-16-le")).decode("ascii")]
            handles = set()
            files = []

            def pipe():
                read, write = w.HANDLE(), w.HANDLE()
                _check(create_pipe(c.byref(read), c.byref(write), None, 0))
                handles.update((read.value, write.value))
                return read.value, write.value

            def open_stream(handle, writing=False):
                mode = "wb" if writing else "rb"
                flags = os.O_BINARY | (os.O_WRONLY if writing else os.O_RDONLY)
                fd = msvcrt.open_osfhandle(handle, flags)
                handles.remove(handle)
                stream = os.fdopen(fd, mode, buffering=0)
                files.append(stream)
                return stream

            attrs = None
            info = ProcessInfo()
            try:
                child_input, local_input = pipe()
                local_output, child_output = pipe()
                startup = StartupInfoEx()
                startup.startup.cb = c.sizeof(startup)
                size = c.c_size_t()
                init_attrs(None, 1, 0, c.byref(size))
                attrs_buffer = c.create_string_buffer(size.value)
                _check(init_attrs(attrs_buffer, 1, 0, c.byref(size)))
                attrs = attrs_buffer
                startup.attributes = c.cast(attrs, c.c_void_p).value
                startup.startup.flags = 0x100
                if self.terminal:
                    if not hasattr(kernel, "CreatePseudoConsole"):
                        raise OSError("ConPTY is unavailable. Use --io-mode pipe")
                    create_console = _api("CreatePseudoConsole", c.c_long, Coord, w.HANDLE, w.HANDLE, w.DWORD, handle_ref)
                    self.close_console = _api("ClosePseudoConsole", None, w.HANDLE)
                    console = w.HANDLE()
                    result = create_console(Coord(cols, rows), child_input, child_output, 0, c.byref(console))
                    if result < 0:
                        raise OSError(f"ConPTY initialization failed ({result:#x})")
                    self.console = console.value
                    _check(set_attr(attrs, 0, 0x20016, self.console, c.sizeof(w.HANDLE), None, None))
                else:
                    local_error, child_error = pipe()
                    inheritable = (w.HANDLE * 3)(child_input, child_output, child_error)
                    for handle in inheritable:
                        _check(inherit_handle(handle, 1, 1))
                    _check(set_attr(attrs, 0, 0x20002, inheritable, c.sizeof(inheritable), None, None))
                    startup.startup.stdin = child_input
                    startup.startup.stdout = child_output
                    startup.startup.stderr = child_error
                self.job = _check(create_job(None, None))
                limits = ExtendedJobLimits()
                limits.basic.flags = 0x2000
                _check(set_job(self.job, 9, c.byref(limits), c.sizeof(limits)))
                command_line = c.create_unicode_buffer(subprocess.list2cmdline(argv))
                flags = 0x80000 | 4 | (0 if self.terminal else 0x08000000)
                _check(create_process(shell, command_line, None, None, not self.terminal, flags, None, None, c.byref(startup), c.byref(info)))
                self.process = info.process
                _check(assign_job(self.job, self.process))
                self.stdin = open_stream(local_input, writing=True)
                self.streams = [("terminal" if self.terminal else "stdout", open_stream(local_output))]
                if not self.terminal:
                    self.streams.append(("stderr", open_stream(local_error)))
                for handle in list(handles):
                    close_handle(handle)
                    handles.remove(handle)
                if resume_thread(info.thread) == 0xFFFFFFFF:
                    raise c.WinError(c.get_last_error())
            except BaseException:
                if self.process:
                    kill_process(self.process, 1)
                    close_handle(self.process)
                for stream in files:
                    stream.close()
                for handle in handles:
                    close_handle(handle)
                if self.console:
                    self.close_console(self.console)
                if self.job:
                    close_handle(self.job)
                raise
            finally:
                if attrs is not None:
                    delete_attrs(attrs)
                if info.thread:
                    close_handle(info.thread)

        def write(self, data):
            _write_all(self.stdin, data)

        def eof(self):
            if self.terminal:
                self.write(b"\x1a\r")
            else:
                self.stdin.close()

        def kill(self):
            with self.job_lock:
                if self.job:
                    _check(kill_job(self.job, 1))

        def wait(self):
            code = w.DWORD()
            try:
                if wait_process(self.process, 0xFFFFFFFF) != 0:
                    raise c.WinError(c.get_last_error())
                _check(exit_code(self.process, c.byref(code)))
            finally:
                close_handle(self.process)
                self.process = None
                with self.job_lock:
                    close_handle(self.job)
                    self.job = None
                if self.console:
                    self.close_console(self.console)
                    self.console = None
            return code.value


def start_process(command, mode, cols, rows):
    if os.name == "nt":
        return WindowsProcess(command, mode, cols, rows)
    return PosixProcess(command, mode, cols, rows)
