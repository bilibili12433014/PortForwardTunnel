#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$BASE_DIR/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"
MAIN_FILE="$BASE_DIR/main.py"
CONFIG_FILE="$BASE_DIR/config.yaml"
LOG_FILE="$BASE_DIR/client.log"
SERVICE_NAME="relay-tunnel-client"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
TMUX_SESSION="relay-tunnel-ui"

require_python() {
  if [ -z "$PYTHON_BIN" ] || [ ! -x "$PYTHON_BIN" ]; then
    echo "python3 was not found"
    exit 1
  fi
}

install_service() {
  require_python
  sudo tee "$SERVICE_FILE" >/dev/null <<EOF
[Unit]
Description=Relay Tunnel Client
After=network.target

[Service]
Type=simple
WorkingDirectory=$ROOT_DIR
ExecStart=$PYTHON_BIN $MAIN_FILE --daemon --config $CONFIG_FILE
Restart=always
RestartSec=3
User=$(id -un)

[Install]
WantedBy=multi-user.target
EOF
  sudo systemctl daemon-reload
  sudo systemctl enable --now "$SERVICE_NAME"
}

service_installed() {
  [ -f "$SERVICE_FILE" ]
}

require_service_installed() {
  if service_installed; then
    return 0
  fi
  echo "Service is not installed yet. Run: bash $0 install"
  exit 1
}

service_running() {
  systemctl is-active --quiet "$SERVICE_NAME"
}

require_service_running() {
  require_service_installed
  if service_running; then
    return 0
  fi
  echo "Service is not running yet. Run: bash $0 start"
  exit 1
}

start_service() {
  require_service_installed
  sudo systemctl start "$SERVICE_NAME"
}

stop_service() {
  require_service_installed
  sudo systemctl stop "$SERVICE_NAME"
}

restart_service() {
  require_service_installed
  sudo systemctl restart "$SERVICE_NAME"
}

status_service() {
  if ! service_installed; then
    echo "Service is not installed yet. Run: bash $0 install"
    return 0
  fi
  sudo systemctl status "$SERVICE_NAME" --no-pager
}

start_ui_session() {
  tmux new-session -d -s "$TMUX_SESSION" "\"$PYTHON_BIN\" \"$MAIN_FILE\" --ui --config \"$CONFIG_FILE\"; status=\$?; echo; echo UI exited with status \$status; echo Press Enter to close this pane; read -r _"
}

session_pane_dead() {
  [ "$(tmux display-message -p -t "$TMUX_SESSION" "#{pane_dead}" 2>/dev/null || echo 0)" = "1" ]
}

attach_ui() {
  require_python
  require_service_running
  if ! command -v tmux >/dev/null 2>&1; then
    echo "tmux is not installed"
    exit 1
  fi
  if tmux has-session -t "$TMUX_SESSION" 2>/dev/null; then
    if session_pane_dead; then
      tmux kill-session -t "$TMUX_SESSION" >/dev/null 2>&1 || true
      start_ui_session
    fi
  else
    start_ui_session
  fi
  if [ -n "${TMUX:-}" ]; then
    tmux switch-client -t "$TMUX_SESSION"
  else
    tmux attach -t "$TMUX_SESSION"
  fi
}

run_ui_current() {
  require_python
  require_service_running
  exec "$PYTHON_BIN" "$MAIN_FILE" --ui --config "$CONFIG_FILE"
}

detach_ui() { tmux detach-client -s "$TMUX_SESSION" >/dev/null 2>&1 || true; }
logs() { tail -f "$LOG_FILE"; }

case "${1:-status}" in
  install) install_service ;;
  start) start_service ;;
  stop) stop_service ;;
  restart) restart_service ;;
  status) status_service ;;
  attach) attach_ui ;;
  ui) run_ui_current ;;
  detach) detach_ui ;;
  logs) logs ;;
  *) echo "Usage: $0 {install|start|stop|restart|status|attach|ui|detach|logs}"; exit 1 ;;
esac
