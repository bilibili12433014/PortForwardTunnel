from __future__ import annotations

import os
import queue
import threading
import time
from pathlib import Path
from typing import Any

import urwid
import yaml

from runtime import SocketControlClient


class TunnelUI:
    def __init__(self, control: Any):
        self.control = control
        self.state: dict[str, Any] = {}
        self.clients: list[dict[str, Any]] = []
        self.selected_client: str = ""
        self.selected_pairing_key: str = ""
        self.status_text = urwid.Text("准备连接")
        self.summary_text = urwid.Text("")
        self.detail_text = urwid.Text("")
        self.form_hint_text = urwid.Text("选择左侧客户端可自动填入目标名称，选择中间配对可加载配置。")
        self.client_list = urwid.SimpleFocusListWalker([])
        self.pairing_list = urwid.SimpleFocusListWalker([])
        self.target_edit = urwid.Edit("远程客户端: ")
        self.secret_edit = urwid.Edit("远程主机密钥: ")
        self.local_port_edit = urwid.Edit("本地监听端口: ")
        self.remote_port_edit = urwid.Edit("远程转发端口: ")
        self.auto_connect = urwid.CheckBox("启动时自动连接", state=True)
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
        ]
        header = urwid.Pile([
            urwid.AttrMap(urwid.Padding(urwid.Text("转发隧道客户端", align="center"), left=1, right=1), "title"),
            urwid.Padding(self.summary_text, left=1, right=1),
            urwid.Padding(self.status_text, left=1, right=1),
            urwid.Divider("-"),
            urwid.Padding(self._build_action_bar(), left=1, right=1),
        ])
        left_panel = urwid.LineBox(urwid.ListBox(self.client_list), title="服务器客户端")
        center_panel = urwid.LineBox(urwid.ListBox(self.pairing_list), title="已保存配对")
        right_panel = urwid.LineBox(self._build_form_panel(), title="配对配置")
        body = urwid.Columns([
            (28, left_panel),
            (44, center_panel),
            right_panel,
        ], dividechars=1)
        footer = urwid.Pile([
            urwid.Padding(self.detail_text, left=1, right=1),
            urwid.Padding(urwid.Text("客户端日志仅写入 .log 文件，不直接输出到终端。按 q 退出。"), left=1, right=1),
        ])
        self.frame = urwid.Frame(body=body, header=header, footer=footer)
        self.loop = urwid.MainLoop(self.frame, self.palette, unhandled_input=self.unhandled_input)
        self.loop.set_alarm_in(0.1, self._poll)

    def _build_action_bar(self):
        buttons = [
            self._action_button("刷新", self.refresh),
            self._action_button("保存配对", self.save_pairing),
            self._action_button("连接配对", self.connect_pairing),
            self._action_button("断开配对", self.disconnect_pairing),
            self._action_button("删除配对", self.delete_pairing),
        ]
        return urwid.GridFlow(buttons, 14, 1, 0, "left")

    def _build_form_panel(self):
        return urwid.ListBox(
            urwid.SimpleFocusListWalker([
                self.form_hint_text,
                urwid.Divider(),
                self.target_edit,
                self.secret_edit,
                self.local_port_edit,
                self.remote_port_edit,
                self.auto_connect,
            ])
        )

    def _action_button(self, label: str, handler):
        button = urwid.Button(label, on_press=handler)
        widget = urwid.AttrMap(urwid.Padding(button, align="left", width=len(label) + 4), "button", focus_map="button_focus")
        return widget

    def _client_button(self, client: dict[str, Any]):
        label = client.get("name", "")
        marker = urwid.Text("在线" if client.get("online") else "离线")
        button = urwid.Button(label, on_press=self.select_client, user_data=label)
        row = urwid.Columns([("pack", urwid.AttrMap(urwid.Padding(button, align="left", width=len(label) + 4), "button", focus_map="button_focus")), ("pack", marker)])
        if self.selected_client == label:
            return urwid.AttrMap(row, "selected")
        return row

    def _pairing_button(self, pairing: dict[str, Any]):
        key = self._pairing_key(pairing)
        label = f"{pairing['target_name']} {pairing['local_port']}->{pairing['remote_port']}"
        status = pairing.get("status", "")
        button = urwid.Button(label, on_press=self.select_pairing, user_data=pairing)
        row = urwid.Columns([
            ("pack", urwid.AttrMap(urwid.Padding(button, align="left", width=min(max(len(label) + 4, 22), 34)), "button", focus_map="button_focus")),
            urwid.Text(status),
        ], dividechars=1)
        if self.selected_pairing_key == key:
            return urwid.AttrMap(row, "selected")
        return row

    def unhandled_input(self, key):
        if key in ("q", "Q"):
            raise urwid.ExitMainLoop()

    def _pairing_key(self, pairing: dict[str, Any]) -> str:
        return f"{pairing.get('target_name', '')}:{pairing.get('local_port', 0)}:{pairing.get('remote_port', 0)}"

    def _read_form(self):
        return {
            "target_name": self.target_edit.edit_text.strip(),
            "remote_secret": self.secret_edit.edit_text.strip(),
            "local_port": int(self.local_port_edit.edit_text.strip() or 0),
            "remote_port": int(self.remote_port_edit.edit_text.strip() or 0),
            "auto_connect": self.auto_connect.get_state(),
        }

    def select_client(self, _button, client_name: str):
        self.selected_client = client_name
        self.target_edit.edit_text = client_name
        self.form_hint_text.set_text(f"已选择远程客户端: {client_name}")
        self._render()

    def select_pairing(self, _button, pairing: dict[str, Any]):
        self.selected_pairing_key = self._pairing_key(pairing)
        self.selected_client = pairing.get("target_name", "")
        self.target_edit.edit_text = pairing.get("target_name", "")
        self.secret_edit.edit_text = pairing.get("remote_secret", "")
        self.local_port_edit.edit_text = str(pairing.get("local_port", ""))
        self.remote_port_edit.edit_text = str(pairing.get("remote_port", ""))
        self.auto_connect.set_state(bool(pairing.get("auto_connect", False)))
        self.form_hint_text.set_text("已加载配对配置，可直接连接、修改或删除。")
        self._render()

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

    def save_pairing(self, *_args):
        self.status_text.set_text("保存中...")
        self._run_async("action", self.control.save_pairing, self._read_form())

    def connect_pairing(self, *_args):
        payload = self._selected_pairing_payload() or self._read_form()
        self.status_text.set_text("连接中...")
        self._run_async("action", self.control.connect_pairing, payload)

    def disconnect_pairing(self, *_args):
        payload = self._selected_pairing_payload() or self._read_form()
        self.status_text.set_text("断开中...")
        self._run_async("action", self.control.disconnect_pairing, payload)

    def delete_pairing(self, *_args):
        payload = self._selected_pairing_payload() or self._read_form()
        self.status_text.set_text("删除中...")
        self._run_async("action", self.control.delete_pairing, payload)

    def _selected_pairing_payload(self):
        for pairing in self.state.get("pairings", []):
            if self._pairing_key(pairing) == self.selected_pairing_key:
                return pairing
        return None

    def _clients_status_text(self) -> str:
        if not self.state.get("connected"):
            return "服务器未连接"
        updated_at = self.state.get("clients_updated_at", 0.0)
        if updated_at:
            return f"客户端列表最近刷新: {time.strftime('%H:%M:%S', time.localtime(updated_at))}"
        if self.state.get("clients_refreshing"):
            return "客户端列表刷新中..."
        requested_at = self.state.get("clients_requested_at", 0.0)
        if requested_at:
            return "客户端列表请求已发出，等待服务端响应"
        return "等待首次列表刷新"

    def _render(self):
        self.client_list.clear()
        if self.clients:
            for client in self.clients:
                self.client_list.append(self._client_button(client))
        else:
            self.client_list.append(urwid.Text("暂无客户端" if self.state.get("clients_updated_at") else self._clients_status_text()))
        self.pairing_list.clear()
        if self.state.get("pairings", []):
            for pairing in self.state.get("pairings", []):
                self.pairing_list.append(self._pairing_button(pairing))
        else:
            self.pairing_list.append(urwid.Text("暂无已保存配对"))
        connected = "已连接" if self.state.get("connected") else "未连接"
        streams = self.state.get("streams", 0)
        client_count = len(self.clients)
        self.summary_text.set_text(f"当前客户端: {self.state.get('client', '-')}  服务器: {self.state.get('server', '-')}  状态: {connected}  服务器客户端: {client_count}  活跃流: {streams}")
        selected = self._selected_pairing_payload()
        if selected:
            detail = f"当前配对: {selected.get('target_name')}  本地 {selected.get('local_port')} -> 远程 {selected.get('remote_port')}  状态: {selected.get('status')}"
            if selected.get("last_error"):
                detail += f"  错误: {selected.get('last_error')}"
            self.detail_text.set_text(detail)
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
                    self._render()
                    if self.state.get("exit_reason"):
                        self.status_text.set_text(self.state.get("exit_reason"))
                        raise urwid.ExitMainLoop()
                    self.status_text.set_text("已连接，列表已更新" if self.state.get("clients_updated_at") else self._clients_status_text())
                    self.last_auto_refresh = time.time()
                else:
                    self.status_text.set_text(str(result))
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

