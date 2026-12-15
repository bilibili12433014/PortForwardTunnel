from __future__ import annotations

import argparse
import os
import signal
import sys
from importlib import import_module
from pathlib import Path

CLIENT_DIR = Path(__file__).resolve().parent
ROOT = CLIENT_DIR.parent
PACKAGE = __package__ or CLIENT_DIR.name
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def stop_daemon(_signum, _frame):
    raise SystemExit(0)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--daemon", action="store_true")
    parser.add_argument("--ui", action="store_true")
    parser.add_argument("--config", default=str(CLIENT_DIR / "config.yaml"))
    args = parser.parse_args()

    config_path = Path(args.config)
    runtime = import_module(".runtime", PACKAGE)
    if args.daemon:
        if os.name != "nt":
            signal.signal(signal.SIGTERM, stop_daemon)
        runtime.ClientRuntime(config_path).run_forever()
        return
    ui = import_module(".ui", PACKAGE)

    if args.ui:
        ui.TunnelUI(ui.build_socket_control(config_path)).run()
        return
    client = runtime.ClientRuntime(config_path)
    try:
        client.start(with_control=True)
        ui.TunnelUI(runtime.RuntimeControlProxy(client)).run()
    finally:
        client.shutdown_tasks()


if __name__ == "__main__":
    main()
