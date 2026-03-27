from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import urwid
import yaml

from runtime import SocketControlClient


class TunnelUI:
    def __init__(self, control: Any):
        self.control = control
        self.state = {}
        self.status_text = urwid.Text("初始化中")
        self.client_list = urwid.SimpleFocusListWalker([])
        self.pairing_list = urwid.SimpleFocusListWalker([])
        self.target_edit = urwid.Edit("远程客户端: ")
        self.secret_edit = urwid.Edit("远程主机密钥: ")
        self.local_port_edit = urwid.Edit("本地监听端口: ")
        self.remote_port_edit = urwid.Edit("远程转发端口: ")
        self.auto_connect = urwid.CheckBox("启动时自动连接", state=True)
        header = urwid.Pile([
            urwid.Text("转发隧道客户端  按 q 退出 UI"),
            self.status_text,
            urwid.Columns([
                urwid.Button("刷新", on_press=self.refresh),
                urwid.Button("保存配对", on_press=self.save_pairing),
                urwid.Button("连接", on_press=self.connect_pairing),
                urwid.Button("断开", on_press=self.disconnect_pairing),
                urwid.Button("删除", on_press=self.delete_pairing),
            ], dividechars=1),
            self.target_edit,
            self.secret_edit,
            self.local_port_edit,
            self.remote_port_edit,
            self.auto_connect,
        ])
        body = urwid.Columns([
            (35, urwid.LineBox(urwid.ListBox(self.client_list), title="服务器客户端")),
            urwid.LineBox(urwid.ListBox(self.pairing_list), title="已保存配对"),
        ])
        self.frame = urwid.Frame(body=body, header=header)
        self.loop = urwid.MainLoop(self.frame, unhandled_input=self.unhandled_input)
        self.loop.set_alarm_in(0.1, self._poll)

    def unhandled_input(self, key):
        if key in ("q", "Q"):
            raise urwid.ExitMainLoop()

    def selected_pairing(self):
        focus, _ = self.pairing_list.get_focus()
        return getattr(focus, "payload", None) if focus else None

    def _read_form(self):
        return {
            "target_name": self.target_edit.edit_text.strip(),
            "remote_secret": self.secret_edit.edit_text.strip(),
            "local_port": int(self.local_port_edit.edit_text.strip() or 0),
            "remote_port": int(self.remote_port_edit.edit_text.strip() or 0),
            "auto_connect": self.auto_connect.get_state(),
        }

    def refresh(self, *_args):
        self.state = self.control.get_state()
        clients = self.control.list_clients().get("clients", [])
        self.client_list.clear()
        for client in clients:
            marker = "在线" if client.get("online") else "离线"
            self.client_list.append(urwid.AttrMap(urwid.Text(f"{client.get('name')} [{marker}]"), None, focus_map="reversed"))
        self.pairing_list.clear()
        for pairing in self.state.get("pairings", []):
            text = f"{pairing['target_name']} 127.0.0.1:{pairing['local_port']} -> {pairing['remote_port']} [{pairing['status']}]"
            if pairing.get("last_error"):
                text += f" {pairing['last_error']}"
            widget = urwid.AttrMap(urwid.Text(text), None, focus_map="reversed")
            widget.payload = pairing
            self.pairing_list.append(widget)
        self.status_text.set_text(f"当前客户端: {self.state.get('client')}  服务器: {self.state.get('server')}  已连接: {self.state.get('connected')}  活跃流: {self.state.get('streams')}")

    def save_pairing(self, *_args):
        result = self.control.save_pairing(self._read_form())
        self.status_text.set_text(result.get("message", "saved"))
        self.refresh()

    def connect_pairing(self, *_args):
        payload = self.selected_pairing() or self._read_form()
        result = self.control.connect_pairing(payload)
        self.status_text.set_text(result.get("message", "connecting"))
        self.refresh()

    def disconnect_pairing(self, *_args):
        payload = self.selected_pairing() or self._read_form()
        result = self.control.disconnect_pairing(payload)
        self.status_text.set_text(result.get("message", "stopped"))
        self.refresh()

    def delete_pairing(self, *_args):
        payload = self.selected_pairing() or self._read_form()
        result = self.control.delete_pairing(payload)
        self.status_text.set_text(result.get("message", "deleted"))
        self.refresh()

    def _poll(self, loop, _data):
        try:
            self.refresh()
        except Exception as exc:
            self.status_text.set_text(str(exc))
        loop.set_alarm_in(2, self._poll)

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
