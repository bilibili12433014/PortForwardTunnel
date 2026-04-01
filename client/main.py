from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLIENT_DIR = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(CLIENT_DIR) not in sys.path:
    sys.path.insert(0, str(CLIENT_DIR))

from runtime import ClientRuntime, RuntimeControlProxy


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--daemon", action="store_true")
    parser.add_argument("--ui", action="store_true")
    parser.add_argument("--config", default=str(CLIENT_DIR / "config.yaml"))
    args = parser.parse_args()

    config_path = Path(args.config)
    if args.daemon:
        ClientRuntime(config_path).run_forever()
        return
    from ui import TunnelUI, build_socket_control

    if args.ui:
        TunnelUI(build_socket_control(config_path)).run()
        return
    runtime = ClientRuntime(config_path)
    runtime.start(with_control=True)
    TunnelUI(RuntimeControlProxy(runtime)).run()


if __name__ == "__main__":
    main()