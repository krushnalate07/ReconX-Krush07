#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

LAB_DIR="/tmp/reconx-lab"
PID_DIR="$LAB_DIR/pids"

fail() {
    echo "[ERROR] $*" >&2
    exit 1
}

echo "=========================================="
echo "       ReconX Lab Shutdown Manager"
echo "       Authorized Local Lab Only"
echo "=========================================="

if [[ ! -e "$LAB_DIR" ]]; then
    echo "[INFO] No lab runtime directory found."
    exit 0
fi

[[ ! -L "$LAB_DIR" ]] ||
    fail "Unsafe runtime directory."

[[ -d "$LAB_DIR" && -O "$LAB_DIR" ]] ||
    fail "Invalid runtime directory ownership."

[[ "$(stat -c '%a' "$LAB_DIR")" == "700" ]] ||
    fail "Invalid runtime directory permissions."

[[ ! -L "$LAB_DIR/manager.lock" ]] ||
    fail "Unsafe lock file."

exec 9>"$LAB_DIR/manager.lock"

flock -n 9 ||
    fail "Another lab manager is running."

if [[ ! -e "$PID_DIR" ]]; then
    echo "[INFO] No managed PID directory found."
    echo "[INFO] No processes were stopped."
    exit 0
fi

[[ ! -L "$PID_DIR" ]] ||
    fail "Unsafe PID directory."

[[ -d "$PID_DIR" && -O "$PID_DIR" ]] ||
    fail "Invalid PID directory ownership."

[[ "$(stat -c '%a' "$PID_DIR")" == "700" ]] ||
    fail "Invalid PID directory permissions."

"$(
    cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
    pwd
)/venv/bin/python" - "$PID_DIR" <<'PY'
import os
import select
import signal
import sys
from pathlib import Path

pid_dir = Path(sys.argv[1])

services = [
    "load_balancer",
    "waf",
    "dns",
    "https",
    "http",
]

stopped = 0
inactive = 0
failed = 0


def process_start_time(pid):
    data = Path(f"/proc/{pid}/stat").read_text()
    fields = data.rsplit(")", 1)[1].split()
    return fields[19]


for name in services:
    record = pid_dir / f"{name}.pid"

    if record.is_symlink():
        print(f"[ERROR] Unsafe PID record: {name}")
        failed += 1
        continue

    if not record.exists():
        print(f"[SKIP] {name}: no managed PID")
        inactive += 1
        continue

    fd = None

    try:
        if not record.is_file():
            raise ValueError("Invalid PID record")

        pid_text, expected_start = record.read_text().split()

        pid = int(pid_text)

        if pid <= 1 or not expected_start.isdigit():
            raise ValueError("Invalid process identity")

        fd = os.pidfd_open(pid)

        if process_start_time(pid) != expected_start:
            print(f"[SKIP] {name}: stale PID record")
            record.unlink()
            inactive += 1
            continue

        signal.pidfd_send_signal(fd, signal.SIGTERM)

        poller = select.poll()
        poller.register(fd, select.POLLIN)

        if poller.poll(5000):
            record.unlink()
            print(f"[STOPPED] {name} (PID: {pid})")
            stopped += 1
        else:
            print(f"[WARNING] {name}: shutdown timed out")
            failed += 1

    except (ProcessLookupError, FileNotFoundError):
        record.unlink(missing_ok=True)
        print(f"[INACTIVE] {name}")
        inactive += 1

    except (OSError, ValueError, IndexError) as exc:
        print(f"[ERROR] {name}: {exc}")
        failed += 1

    finally:
        if fd is not None:
            os.close(fd)


print()
print("========== Shutdown Summary ==========")
print(f"Processes Stopped : {stopped}")
print(f"Inactive / Skipped: {inactive}")
print(f"Failures          : {failed}")
print("======================================")

sys.exit(1 if failed else 0)
PY

echo
echo "[INFO] SSL certificates preserved."
echo "[INFO] Server logs preserved."
echo "[INFO] ReconX project files preserved."
