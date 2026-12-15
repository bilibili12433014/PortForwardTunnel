from __future__ import annotations

import os
import queue
import threading
import time
from pathlib import Path
from typing import Any

import urwid
import yaml

from .runtime import SocketControlClient


class ClickableRow(urwid.WidgetWrap):
    def __init__(self, widget: urwid.Widget, on_press, user_data=None, normal_attr=None, focus_attr="button_focus"):
        self._on_press = on_press
        self._user_data = user_data
        super().__init__(urwid.AttrMap(widget, normal_attr, focus_attr))

    def selectable(self):
        return True

    def keypress(self, size, key):
        if key in ("enter", " "):
            self._on_press(self, self._user_data)
            return None
        return key

    def mouse_event(self, size, event, button, col, row, focus):
        if button == 1 and event == "mouse press":
            self._on_press(self, self._user_data)
            return True
        return False


class TunnelUI:
    def __init__(self, control: Any):
        self.control = control
        self.state: dict[str, Any] = {}
        self.clients: list[dict[str, Any]] = []
        self.remotes: list[dict[str, Any]] = []
        self.selected_client: str = ""
        self.selected_pairing_key: str = ""
        self.selection_mode = "none"
        self.status_text = urwid.Text("准备连接")
        self.summary_text = urwid.Text("")
        self.detail_text = urwid.Text("")
        self.client_hint_text = urwid.Text("")
        self.remote_status_text = urwid.Text("")
        self.forward_hint_text = urwid.Text("")
        self.selected_client_text = urwid.Text("目标客户端: -")
        self.client_list = urwid.SimpleFocusListWalker([])
        self.pairing_list = urwid.SimpleFocusListWalker([])
        self.config_items = urwid.SimpleFocusListWalker([])
        self.secret_edit = urwid.Edit("远程主机密钥: ")
        self.local_port_edit = urwid.Edit("本地监听端口: ")
        self.remote_port_edit = urwid.Edit("远程转发端口: ")
        self.auto_connect = urwid.CheckBox("启动时自动连接", state=True)
        self.allow_external_access = urwid.CheckBox("允许其他机器访问", state=False)
        self.result_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.refresh_inflight = False
        self.last_auto_refresh = 0.0
        self.palette = [
            ("title", "black,bold", "light gray"),
            ("panel", "white", "black"),
            ("muted", "dark cyan", "black"),
            ("good", "dark green,bold", "black"),
            ("bad", "dark red,bold", "black"),
            ("button", "black", "dark cyan"),
            ("button_focus", "white,bold", "dark blue"),
            ("selected", "black", "dark green"),
            ("table_header", "white,bold", "dark gray"),
        ]
        self._set_idle_mode_texts()
        header = urwid.Pile([
            urwid.AttrMap(urwid.Padding(urwid.Text("转发隧道客户端", align="center"), left=1, right=1), "title"),
            urwid.Padding(self.summary_text, left=1, right=1),
            urwid.Padding(self.status_text, left=1, right=1),
            urwid.Divider("-"),
            urwid.Padding(self._build_action_bar(), left=1, right=1),
        ])
        left_panel = urwid.LineBox(urwid.ListBox(self.client_list), title="服务器客户端")
        center_panel = urwid.LineBox(self._build_forward_panel(), title="转发组")
        right_panel = urwid.LineBox(self._build_config_panel(), title="配置区")
        body = urwid.Columns([(34, left_panel), (42, center_panel), right_panel], dividechars=1)
        footer = urwid.Pile([
            urwid.Padding(self.detail_text, left=1, right=1),
            urwid.Padding(urwid.Text("客户端日志仅写入 .log 文件，不直接输出到终端。按 q 退出。"), left=1, right=1),
        ])
        self.frame = urwid.Frame(body=body, header=header, footer=footer)
        self.loop = urwid.MainLoop(self.frame, self.palette, unhandled_input=self.unhandled_input)
        self.loop.set_alarm_in(0.1, self._poll)

    def _build_action_bar(self):
        buttons = [
            ("刷新", self.refresh),
            ("保存密钥", self.save_remote),
            ("保存转发", self.save_pairing),
            ("连接转发", self.connect_pairing),
            ("断开转发", self.disconnect_pairing),
            ("删除转发", self.delete_pairing),
            ("启停API", self.toggle_task_api),
        ]
        cells = []
        for label, handler in buttons:
            text = urwid.Text(f"<  {label.strip()}  >", wrap="clip")
            cells.append((ClickableRow(text, handler, normal_attr="button"), text.pack()[0]))
        bar = urwid.GridFlow([button for button, _ in cells], max(width for _, width in cells), 1, 0, "left")
        bar.contents[:] = [(button, bar.options(width_amount=width)) for button, width in cells]
        return bar

    def _build_forward_panel(self):
        header = urwid.AttrMap(
            urwid.Columns([
                (12, urwid.Text("客户端名称")),
                (10, urwid.Text("本地->远程")),
                (16, urwid.Text("状态")),
            ], dividechars=1),
            "table_header",
        )
        return urwid.Pile([
            ("pack", header),
            ("pack", urwid.Divider()),
            ("weight", 1, urwid.ListBox(self.pairing_list)),
        ])

    def _build_config_panel(self):
        self._rebuild_config_panel()
        return urwid.ListBox(self.config_items)

    def _section_title(self, text: str):
        return urwid.AttrMap(urwid.Text(text), "table_header")

    def _set_idle_mode_texts(self) -> None:
        self.selection_mode = "none"
        self.client_hint_text.set_text("从左侧选择一个客户端以设置密钥和新增转发，或从中间选择一个转发组进行编辑。")
        self.forward_hint_text.set_text("保存转发会根据当前选中内容自动新增或更新。")
        self.selected_client_text.set_text("目标客户端: -")
        self.remote_status_text.set_text("请先从左侧选择一个客户端")

    def _set_client_mode_texts(self, client_name: str) -> None:
        self.selection_mode = "client"
        self.selected_client_text.set_text(f"目标客户端: {client_name}")
        self.client_hint_text.set_text(f"已选择客户端 {client_name}，这里可以设置该客户端密钥并新增转发。")
        self.forward_hint_text.set_text("填写端口后点击“保存转发”即可新增一条转发；若已存在会直接提示。")

    def _set_pairing_mode_texts(self, pairing: dict[str, Any]) -> None:
        self.selection_mode = "pairing"
        self.selected_client_text.set_text(f"目标客户端: {pairing.get('target_name', '-')}")
        self.client_hint_text.set_text("已选择转发组，配置区当前只编辑这条转发。")
        self.forward_hint_text.set_text("点击“保存转发”会更新当前选中的转发组。")

    def _rebuild_config_panel(self) -> None:
        items: list[Any] = [self.client_hint_text, urwid.Divider()]
        if self.selection_mode == "client":
            items.extend([
                self.selected_client_text,
                self._section_title("密钥设置"),
                self.remote_status_text,
                self.secret_edit,
                urwid.Divider(),
                self._section_title("转发设置"),
                self.forward_hint_text,
                self.local_port_edit,
                self.remote_port_edit,
                self.auto_connect,
                self.allow_external_access,
            ])
        elif self.selection_mode == "pairing":
            items.extend([
                self.selected_client_text,
                self._section_title("转发设置"),
                self.forward_hint_text,
                self.local_port_edit,
                self.remote_port_edit,
                self.auto_connect,
                self.allow_external_access,
            ])
        else:
            items.extend([
                self.selected_client_text,
                self.forward_hint_text,
            ])
        self.config_items[:] = items

    def _pairing_key(self, pairing: dict[str, Any]) -> str:
        return f"{pairing.get('target_name', '')}:{pairing.get('local_port', 0)}:{pairing.get('remote_port', 0)}"

    def _display_status(self, status: str) -> str:
        value = str(status or "")
        if value == "waiting_reconnect":
            return "reconnecting"
        return value

    def _remote_for(self, client_name: str) -> dict[str, Any] | None:
        for remote in self.remotes:
            if remote.get("target_name") == client_name:
                return remote
        return None

    def _selected_pairing_payload(self) -> dict[str, Any] | None:
        for pairing in self.state.get("pairings", []):
            if self._pairing_key(pairing) == self.selected_pairing_key:
                return pairing
        return None

    def _read_remote_payload(self) -> dict[str, Any]:
        return {"target_name": self.selected_client, "remote_secret": self.secret_edit.edit_text.strip()}

    def _parse_port(self, value: str, label: str) -> int:
        text = value.strip()
        if not text:
            raise ValueError(f"{label}不能为空")
        if not text.isdigit():
            raise ValueError(f"{label}必须是数字")
        port = int(text)
        if port < 1 or port > 65535:
            raise ValueError(f"{label}必须在 1 到 65535 之间")
        return port

    def _read_new_pairing_payload(self) -> dict[str, Any]:
        return {
            "target_name": self.selected_client,
            "local_port": self._parse_port(self.local_port_edit.edit_text, "本地监听端口"),
            "remote_port": self._parse_port(self.remote_port_edit.edit_text, "远程转发端口"),
            "auto_connect": self.auto_connect.get_state(),
            "allow_external_access": self.allow_external_access.get_state(),
        }

    def _read_edit_pairing_payload(self) -> dict[str, Any] | None:
        pairing = self._selected_pairing_payload()
        if not pairing:
            return None
        return {
            "target_name": str(pairing.get("target_name", "")),
            "local_port": self._parse_port(self.local_port_edit.edit_text, "本地监听端口"),
            "remote_port": self._parse_port(self.remote_port_edit.edit_text, "远程转发端口"),
            "auto_connect": self.auto_connect.get_state(),
            "allow_external_access": self.allow_external_access.get_state(),
            "editing": True,
            "original_target_name": str(pairing.get("target_name", "")),
            "original_local_port": int(pairing.get("local_port", 0) or 0),
            "original_remote_port": int(pairing.get("remote_port", 0) or 0),
        }

    def _clear_forward_inputs(self) -> None:
        self.local_port_edit.edit_text = ""
        self.remote_port_edit.edit_text = ""
        self.auto_connect.set_state(True)
        self.allow_external_access.set_state(False)

    def _ensure_selection_state(self) -> None:
        pairing = self._selected_pairing_payload()
        if self.selection_mode == "pairing" and not pairing:
            self.selected_pairing_key = ""
            if self.selected_client:
                self._set_client_mode_texts(self.selected_client)
            else:
                self._set_idle_mode_texts()

    def _run_async(self, kind: str, func, *args):
        def worker():
            try:
                self.result_queue.put((kind, (True, func(*args))))
            except Exception as exc:
                self.result_queue.put((kind, (False, str(exc))))
        threading.Thread(target=worker, daemon=True).start()

    def _fetch_snapshot(self):
        return self.control.get_state()

    def refresh(self, *_args):
        if self.refresh_inflight:
            return
        self.refresh_inflight = True
        self.status_text.set_text("刷新中...")
        self._run_async("refresh", self._fetch_snapshot)

    def toggle_task_api(self, *_args):
        self.status_text.set_text("正在切换API...")
        self._run_async("action", self.control.set_task_api, not self.state.get("task_api_enabled", False))

    def save_remote(self, *_args):
        if self.selection_mode != "client" or not self.selected_client:
            self.status_text.set_text("请先在左侧选择服务器客户端，再保存该客户端密钥")
            return
        self.status_text.set_text("保存密钥中...")
        self._run_async("action", self.control.save_remote, self._read_remote_payload())

    def save_pairing(self, *_args):
        if self.selection_mode == "client":
            if not self.selected_client:
                self.status_text.set_text("请先选择服务器客户端")
                return
            try:
                payload = self._read_new_pairing_payload()
            except ValueError as exc:
                self.status_text.set_text(str(exc))
                return
            self.status_text.set_text("保存转发中...")
            self._run_async("save_pairing_create", self.control.save_pairing, payload)
            return
        if self.selection_mode == "pairing":
            try:
                payload = self._read_edit_pairing_payload()
            except ValueError as exc:
                self.status_text.set_text(str(exc))
                return
            if not payload:
                self.status_text.set_text("请先从中间列表选择转发组")
                return
            self.status_text.set_text("更新转发中...")
            self._run_async("save_pairing_edit", self.control.save_pairing, payload)
            return
        self.status_text.set_text("请先选择服务器客户端或转发组")

    def connect_pairing(self, *_args):
        payload = self._selected_pairing_payload()
        if not payload:
            self.status_text.set_text("请先从中间列表选择转发组")
            return
        self.status_text.set_text("连接转发中...")
        self._run_async("action", self.control.connect_pairing, payload)

    def disconnect_pairing(self, *_args):
        payload = self._selected_pairing_payload()
        if not payload:
            self.status_text.set_text("请先从中间列表选择转发组")
            return
        self.status_text.set_text("断开转发中...")
        self._run_async("action", self.control.disconnect_pairing, payload)

    def delete_pairing(self, *_args):
        payload = self._selected_pairing_payload()
        if not payload:
            self.status_text.set_text("请先从中间列表选择转发组")
            return
        self.status_text.set_text("删除转发中...")
        self._run_async("action", self.control.delete_pairing, payload)

    def select_client(self, _button, client_name: str):
        self.selected_client = client_name
        self.selected_pairing_key = ""
        remote = self._remote_for(client_name) or {}
        self.secret_edit.edit_text = str(remote.get("remote_secret", ""))
        self._clear_forward_inputs()
        self._set_client_mode_texts(client_name)
        self._render()

    def select_pairing(self, _button, pairing: dict[str, Any]):
        self.selected_pairing_key = self._pairing_key(pairing)
        self.selected_client = str(pairing.get("target_name", ""))
        self.local_port_edit.edit_text = str(pairing.get("local_port", ""))
        self.remote_port_edit.edit_text = str(pairing.get("remote_port", ""))
        self.auto_connect.set_state(bool(pairing.get("auto_connect", False)))
        self.allow_external_access.set_state(bool(pairing.get("allow_external_access", False)))
        self._set_pairing_mode_texts(pairing)
        self._render()

    def _client_row(self, client: dict[str, Any]):
        name = str(client.get("name", ""))
        remote = self._remote_for(name) or {}
        online = "在线" if client.get("online") else "离线"
        secret = "已配密钥" if remote.get("secret_configured") else "未配密钥"
        count = f"转发 {remote.get('forward_count', 0)}"
        row = urwid.Columns([
            (11, urwid.Text(name, wrap="clip")),
            (4, urwid.Text(online, wrap="clip")),
            (7, urwid.Text(secret, wrap="clip")),
            urwid.Text(count, wrap="clip"),
        ], dividechars=1)
        selected = self.selected_client == name
        return ClickableRow(row, self.select_client, name, normal_attr="selected" if selected else None, focus_attr="selected" if selected else None)

    def _pairing_row(self, pairing: dict[str, Any]):
        key = self._pairing_key(pairing)
        name = str(pairing.get("target_name", ""))
        ports = f"{pairing.get('local_port')}->{pairing.get('remote_port')}"
        status = self._display_status(str(pairing.get("status", "")))
        row = urwid.Columns([
            (12, urwid.Text(name, wrap="clip")),
            (10, urwid.Text(ports, wrap="clip")),
            (16, urwid.Text(status, wrap="clip")),
        ], dividechars=1)
        selected = self.selected_pairing_key == key
        return ClickableRow(row, self.select_pairing, pairing, normal_attr="selected" if selected else None, focus_attr="selected" if selected else None)

    def _clients_status_text(self) -> str:
        if not self.state.get("connected"):
            return self.state.get("connection_error") or "服务器未连接"
        updated_at = self.state.get("clients_updated_at", 0.0)
        if updated_at:
            return f"客户端列表最近刷新: {time.strftime('%H:%M:%S', time.localtime(updated_at))}"
        if self.state.get("clients_refreshing"):
            return "客户端列表刷新中..."
        return "等待首次列表刷新"

    def _render(self):
        self._ensure_selection_state()
        self.client_list.clear()
        if self.clients:
            for client in self.clients:
                self.client_list.append(self._client_row(client))
        else:
            self.client_list.append(urwid.Text(self._clients_status_text()))
        self.pairing_list.clear()
        if self.state.get("pairings"):
            for pairing in self.state.get("pairings", []):
                self.pairing_list.append(self._pairing_row(pairing))
        else:
            self.pairing_list.append(urwid.Text("暂无转发组"))
        remote = self._remote_for(self.selected_client) or {}
        if self.selection_mode == "client" and self.selected_client:
            secret_status = "已配置远程主机密钥" if remote.get("secret_configured") else "尚未配置远程主机密钥"
            self.remote_status_text.set_text(secret_status)
        elif self.selection_mode == "none":
            self.remote_status_text.set_text("请先从左侧选择一个客户端")
        self._rebuild_config_panel()
        connected = "已连接" if self.state.get("connected") else "未连接"
        permission = "可发起转发" if self.state.get("can_open_tunnels") else ("仅允许被转发" if self.state.get("connected") else "未登录")
        api_state = str(self.state.get("task_api_port", 8400)) if self.state.get("task_api_enabled") else "关闭"
        if self.state.get("task_api_error"):
            api_state = "异常"
        self.summary_text.set_text(f"当前客户端: {self.state.get('client', '-')}  服务器: {self.state.get('server', '-')}  状态: {connected}  权限: {permission}  服务器客户端: {len(self.clients)}  转发组: {len(self.state.get('pairings', []))}  活跃流: {self.state.get('streams', 0)}  API端口: {api_state}")
        selected = self._selected_pairing_payload()
        if selected:
            access_scope = "允许外部访问" if selected.get("allow_external_access") else "仅本机访问"
            detail = f"当前转发: {selected.get('target_name')}  本地 {selected.get('local_port')} -> 远程 {selected.get('remote_port')}  状态: {self._display_status(selected.get('status'))}  访问: {access_scope}"
            if selected.get("last_error"):
                detail += f"  错误: {selected.get('last_error')}"
            self.detail_text.set_text(detail)
        elif self.selected_client:
            self.detail_text.set_text(f"当前客户端: {self.selected_client}  已配置转发数: {remote.get('forward_count', 0)}")
        else:
            self.detail_text.set_text(self._clients_status_text())

    def _drain_results(self):
        while True:
            try:
                kind, payload = self.result_queue.get_nowait()
            except queue.Empty:
                return
            ok, result = payload
            if kind == "refresh":
                self.refresh_inflight = False
                if ok:
                    self.state = result
                    self.clients = list(result.get("remote_clients", []))
                    self.remotes = list(result.get("remotes", []))
                    self._render()
                    if self.state.get("exit_reason"):
                        self.status_text.set_text(self.state.get("exit_reason"))
                        raise urwid.ExitMainLoop()
                    if self.state.get("connected"):
                        notice = str(self.state.get("connection_notice", "")).strip()
                        if notice:
                            self.status_text.set_text(notice)
                        elif self.state.get("can_open_tunnels"):
                            self.status_text.set_text("已连接服务器，可发起转发")
                        else:
                            self.status_text.set_text("已连接服务器，但当前登录密钥仅允许被转发")
                    else:
                        self.status_text.set_text(self.state.get("connection_error") or "未连接到服务器")
                    self.last_auto_refresh = time.time()
                else:
                    self.status_text.set_text(str(result))
            elif kind == "save_pairing_create":
                if ok and isinstance(result, dict):
                    self.status_text.set_text(result.get("message", "完成"))
                    if result.get("ok"):
                        self._clear_forward_inputs()
                else:
                    self.status_text.set_text(str(result))
                self.refresh_inflight = False
                self.refresh()
            elif kind == "save_pairing_edit":
                if ok and isinstance(result, dict):
                    self.status_text.set_text(result.get("message", "完成"))
                    if result.get("ok"):
                        self.selected_pairing_key = f"{result.get('target_name', '')}:{result.get('local_port', 0)}:{result.get('remote_port', 0)}"
                        self.selected_client = str(result.get("target_name", self.selected_client))
                else:
                    self.status_text.set_text(str(result))
                self.refresh_inflight = False
                self.refresh()
            elif kind == "action":
                if ok and isinstance(result, dict):
                    self.status_text.set_text(result.get("message", "完成"))
                else:
                    self.status_text.set_text(str(result))
                self.refresh_inflight = False
                self.refresh()

    def _poll(self, loop, _data):
        try:
            self._drain_results()
            if not self.refresh_inflight and time.time() - self.last_auto_refresh >= 2.0:
                self.refresh()
        except urwid.ExitMainLoop:
            raise
        except Exception as exc:
            self.refresh_inflight = False
            self.status_text.set_text(str(exc))
        loop.set_alarm_in(0.25, self._poll)

    def unhandled_input(self, key):
        if key in ("q", "Q"):
            raise urwid.ExitMainLoop()

    def run(self):
        self.refresh()
        self.loop.run()


def build_socket_control(config_path: str | Path):
    with open(config_path, "r", encoding="utf-8") as fh:
        config = yaml.safe_load(fh) or {}
    if os.name == "nt":
        endpoint = ("127.0.0.1", int(config.get("client", {}).get("control_port", 4051)))
    else:
        endpoint = config.get("client", {}).get("control_socket", "/tmp/relay_tunnel_control.sock")
    return SocketControlClient(endpoint)
