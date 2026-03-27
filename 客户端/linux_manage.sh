#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$BASE_DIR/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
SERVICE_NAME="relay-tunnel-client"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
TMUX_SESSION="relay-tunnel-ui"

install_service() {
  sudo tee "$SERVICE_FILE" >/dev/null <<EOF
[Unit]
Description=Relay Tunnel Client
After=network.target

[Service]
Type=simple
WorkingDirectory=$ROOT_DIR
ExecStart=$PYTHON_BIN $ROOT_DIR/客户端/main.py --daemon --config $ROOT_DIR/客户端/config.yaml
Restart=always
RestartSec=3
User=$(id -un)

[Install]
WantedBy=multi-user.target
EOF
  sudo systemctl daemon-reload
  sudo systemctl enable --now "$SERVICE_NAME"
}

start_service() { sudo systemctl start "$SERVICE_NAME"; }
stop_service() { sudo systemctl stop "$SERVICE_NAME"; }
restart_service() { sudo systemctl restart "$SERVICE_NAME"; }
status_service() { sudo systemctl status "$SERVICE_NAME" --no-pager; }

attach_ui() {
  if ! command -v tmux >/dev/null 2>&1; then
    echo "tmux 未安装"
    exit 1
  fi
  if tmux has-session -t "$TMUX_SESSION" 2>/dev/null; then
    tmux attach -t "$TMUX_SESSION"
  else
    tmux new-session -s "$TMUX_SESSION" "$PYTHON_BIN $ROOT_DIR/客户端/main.py --ui --config $ROOT_DIR/客户端/config.yaml"
  fi
}

detach_ui() { tmux detach-client -s "$TMUX_SESSION" || true; }
logs() { tail -f "$ROOT_DIR/客户端/client.log"; }

case "${1:-status}" in
  install) install_service ;;
  start) start_service ;;
  stop) stop_service ;;
  restart) restart_service ;;
  status) status_service ;;
  attach) attach_ui ;;
  detach) detach_ui ;;
  logs) logs ;;
  *) echo "用法: $0 {install|start|stop|restart|status|attach|detach|logs}"; exit 1 ;;
esac
