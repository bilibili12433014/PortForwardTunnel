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
        self.remotes: list[dict[str, Any]] = []
        self.selected_client: str = ""
        self.selected_pairing_key: str = ""
        self.status_text = urwid.Text("准备连接")
        self.summary_text = urwid.Text("")
        self.detail_text = urwid.Text("")
        self.client_hint_text = urwid.Text("从左侧选择一个客户端后，在右侧配置密钥和转发。")
        self.remote_status_text = urwid.Text("")
        self.forward_hint_text = urwid.Text("可为同一个客户端保存多组端口转发。")
        self.selected_client_text = urwid.Text("目标客户端: -")
        self.client_list = urwid.SimpleFocusListWalker([])
        self.pairing_list = urwid.SimpleFocusListWalker([])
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
            ("table_header", "white,bold", "dark gray"),
        ]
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
            self._action_button("刷新", self.refresh),
            self._action_button("保存密钥", self.save_remote),
            self._action_button("保存转发", self.save_pairing),
            self._action_button("新建转发", self.new_pairing),
            self._action_button("连接转发", self.connect_pairing),
            self._action_button("断开转发", self.disconnect_pairing),
            self._action_button("删除转发", self.delete_pairing),
        ]
        return urwid.GridFlow(buttons, 14, 1, 0, "left")

    def _build_forward_panel(self):
        header = urwid.AttrMap(
            urwid.Columns([
                (14, urwid.Text("客户端名称")),
                (16, urwid.Text("端口(本地->远程)")),
                urwid.Text("状态"),
            ], dividechars=1),
            "table_header",
        )
        return urwid.Pile([
            ("pack", header),
            ("pack", urwid.Divider()),
            ("weight", 1, urwid.ListBox(self.pairing_list)),
        ])

    def _build_config_panel(self):
        return urwid.ListBox(
            urwid.SimpleFocusListWalker([
                self.client_hint_text,
                urwid.Divider(),
                self.selected_client_text,
                self.remote_status_text,
                self.secret_edit,
                urwid.Divider(),
                self.forward_hint_text,
                self.local_port_edit,
                self.remote_port_edit,
                self.auto_connect,
            ])
        )

    def _action_button(self, label: str, handler):
        button = urwid.Button(label, on_press=handler)
        return urwid.AttrMap(urwid.Padding(button, align="left", width=len(label) + 4), "button", focus_map="button_focus")

    def _pairing_key(self, pairing: dict[str, Any]) -> str:
        return f"{pairing.get('target_name', '')}:{pairing.get('local_port', 0)}:{pairing.get('remote_port', 0)}"

    def _remote_for(self, client_name: str) -> dict[str, Any] | None:
        for remote in self.remotes:
            if remote.get("target_name") == client_name:
                return remote
        return None

    def _selected_pairing_payload(self):
        for pairing in self.state.get("pairings", []):
            if self._pairing_key(pairing) == self.selected_pairing_key:
                return pairing
        return None

    def _selected_client_name(self) -> str:
        payload = self._selected_pairing_payload()
        if payload:
            return str(payload.get("target_name", ""))
        return self.selected_client

    def _read_remote_payload(self):
        return {"target_name": self._selected_client_name(), "remote_secret": self.secret_edit.edit_text.strip()}

    def _read_pairing_payload(self):
        return {
            "target_name": self._selected_client_name(),
            "local_port": int(self.local_port_edit.edit_text.strip() or 0),
            "remote_port": int(self.remote_port_edit.edit_text.strip() or 0),
            "auto_connect": self.auto_connect.get_state(),
        }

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

    def save_remote(self, *_args):
        if not self._selected_client_name():
            self.status_text.set_text("请先选择服务器客户端")
            return
        self.status_text.set_text("保存密钥中...")
        self._run_async("action", self.control.save_remote, self._read_remote_payload())

    def save_pairing(self, *_args):
        if not self._selected_client_name():
            self.status_text.set_text("请先选择服务器客户端")
            return
        self.status_text.set_text("保存转发中...")
        self._run_async("action", self.control.save_pairing, self._read_pairing_payload())

    def connect_pairing(self, *_args):
        payload = self._selected_pairing_payload() or self._read_pairing_payload()
        self.status_text.set_text("连接转发中...")
        self._run_async("action", self.control.connect_pairing, payload)

    def disconnect_pairing(self, *_args):
        payload = self._selected_pairing_payload() or self._read_pairing_payload()
        self.status_text.set_text("断开转发中...")
        self._run_async("action", self.control.disconnect_pairing, payload)

    def delete_pairing(self, *_args):
        payload = self._selected_pairing_payload() or self._read_pairing_payload()
        self.status_text.set_text("删除转发中...")
        self._run_async("action", self.control.delete_pairing, payload)

    def new_pairing(self, *_args):
        self.selected_pairing_key = ""
        self.local_port_edit.edit_text = ""
        self.remote_port_edit.edit_text = ""
        self.auto_connect.set_state(True)
        self.forward_hint_text.set_text("正在为当前客户端新增一条转发。")
        self._render()

    def select_client(self, _button, client_name: str):
        self.selected_client = client_name
        self.selected_pairing_key = ""
        remote = self._remote_for(client_name) or {}
        self.selected_client_text.set_text(f"目标客户端: {client_name}")
        self.secret_edit.edit_text = str(remote.get("remote_secret", ""))
        self.local_port_edit.edit_text = ""
        self.remote_port_edit.edit_text = ""
        self.auto_connect.set_state(True)
        self.client_hint_text.set_text(f"已选择客户端 {client_name}，先保存密钥，再添加多条转发。")
        self.forward_hint_text.set_text("正在为当前客户端新增一条转发。")
        self._render()

    def select_pairing(self, _button, pairing: dict[str, Any]):
        self.selected_pairing_key = self._pairing_key(pairing)
        self.selected_client = str(pairing.get("target_name", ""))
        remote = self._remote_for(self.selected_client) or {}
        self.selected_client_text.set_text(f"目标客户端: {self.selected_client}")
        self.secret_edit.edit_text = str(remote.get("remote_secret", ""))
        self.local_port_edit.edit_text = str(pairing.get("local_port", ""))
        self.remote_port_edit.edit_text = str(pairing.get("remote_port", ""))
        self.auto_connect.set_state(bool(pairing.get("auto_connect", False)))
        self.client_hint_text.set_text(f"已加载 {self.selected_client} 的转发配置。")
        self.forward_hint_text.set_text("可以直接连接、断开、修改或删除当前转发。")
        self._render()

    def _client_row(self, client: dict[str, Any]):
        name = str(client.get("name", ""))
        remote = self._remote_for(name) or {}
        online = "在线" if client.get("online") else "离线"
        secret = "已配密钥" if remote.get("secret_configured") else "未配密钥"
        count = f"转发 {remote.get('forward_count', 0)}"
        button = urwid.Button(name, on_press=self.select_client, user_data=name)
        row = urwid.Columns([
            (14, urwid.AttrMap(urwid.Padding(button, align="left", width=min(max(len(name) + 4, 10), 14)), "button", focus_map="button_focus")),
            (8, urwid.Text(online)),
            (10, urwid.Text(secret)),
            urwid.Text(count),
        ], dividechars=1)
        if self.selected_client == name:
            return urwid.AttrMap(row, "selected")
        return row

    def _pairing_row(self, pairing: dict[str, Any]):
        key = self._pairing_key(pairing)
        name = str(pairing.get("target_name", ""))
        ports = f"{pairing.get('local_port')}->{pairing.get('remote_port')}"
        button = urwid.Button(f"{name:<12}{ports:<16}", on_press=self.select_pairing, user_data=pairing)
        row = urwid.Columns([
            (31, urwid.AttrMap(urwid.Padding(button, align="left", width=31), "button", focus_map="button_focus")),
            urwid.Text(str(pairing.get("status", ""))),
        ], dividechars=1)
        if self.selected_pairing_key == key:
            return urwid.AttrMap(row, "selected")
        return row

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
        remote = self._remote_for(self._selected_client_name() or self.selected_client) or {}
        if self._selected_client_name():
            secret_status = "已配置远程主机密钥" if remote.get("secret_configured") else "尚未配置远程主机密钥"
            self.remote_status_text.set_text(secret_status)
        else:
            self.remote_status_text.set_text("请先从左侧选择一个客户端")
        connected = "已连接" if self.state.get("connected") else "未连接"
        permission = "可发起转发" if self.state.get("can_open_tunnels") else ("仅允许被转发" if self.state.get("connected") else "未登录")
        self.summary_text.set_text(f"当前客户端: {self.state.get('client', '-')}  服务器: {self.state.get('server', '-')}  状态: {connected}  权限: {permission}  服务器客户端: {len(self.clients)}  转发组: {len(self.state.get('pairings', []))}  活跃流: {self.state.get('streams', 0)}")
        selected = self._selected_pairing_payload()
        if selected:
            detail = f"当前转发: {selected.get('target_name')}  本地 {selected.get('local_port')} -> 远程 {selected.get('remote_port')}  状态: {selected.get('status')}"
            if selected.get("last_error"):
                detail += f"  错误: {selected.get('last_error')}"
            self.detail_text.set_text(detail)
        elif self._selected_client_name():
            self.detail_text.set_text(f"当前客户端: {self._selected_client_name()}  已配置转发数: {remote.get('forward_count', 0)}")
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
                    if self.selected_client and not any(item.get("name") == self.selected_client for item in self.clients):
                        self.selected_client = self.selected_client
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



