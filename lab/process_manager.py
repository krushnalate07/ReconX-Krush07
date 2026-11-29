import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
LAB = Path("/tmp/reconx-lab")
PID_DIR = LAB / "pids"
LOG_DIR = LAB / "logs"
CERT = LAB / "cert.pem"

PYTHON = sys.executable
STARTED = []


def start_time(pid):
    data = Path(f"/proc/{pid}/stat").read_text()
    return data.rsplit(")", 1)[1].split()[19]


def validate_file(path):
    if path.is_symlink():
        raise RuntimeError(f"Unsafe symbolic link: {path}")

    if path.exists():
        info = path.stat()

        if not path.is_file():
            raise RuntimeError(f"Invalid file: {path}")

        if info.st_uid != os.geteuid():
            raise RuntimeError(f"Invalid ownership: {path}")

        if info.st_nlink != 1:
            raise RuntimeError(f"Unexpected hard link: {path}")


def exited(fd, timeout=0):
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return bool(poller.poll(timeout))


def start_server(name, args):
    log = LOG_DIR / f"{name}.log"
    record = PID_DIR / f"{name}.pid"

    validate_file(log)
    validate_file(record)

    if record.exists():
        raise RuntimeError(f"Existing PID record: {record}")

    with log.open("ab") as stream:
        os.fchmod(stream.fileno(), 0o600)

        stream.write(
            f"\n--- ReconX startup: {time.ctime()} ---\n".encode()
        )
        stream.flush()

        process = subprocess.Popen(
            [PYTHON, "-u", *args],
            cwd=PROJECT,
            stdin=subprocess.DEVNULL,
            stdout=stream,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )

    entry = {
        "name": name,
        "process": process,
        "fd": None,
        "record": record,
        "identity": None,
    }

    STARTED.append(entry)

    entry["fd"] = os.pidfd_open(process.pid)
    entry["identity"] = start_time(process.pid)

    with record.open("x") as stream:
        stream.write(
            f"{process.pid} {entry['identity']}\n"
        )

    print(f"[STARTED] {name} (PID: {process.pid})")


def rollback():
    print("[ERROR] Startup failed. Rolling back.")

    failures = 0

    for entry in reversed(STARTED):
        name = entry["name"]
        process = entry["process"]
        fd = entry["fd"]
        record = entry["record"]

        try:
            if fd is None:
                if process.poll() is None:
                    fd = os.pidfd_open(process.pid)
                    entry["fd"] = fd

            if fd is not None and not exited(fd):
                try:
                    signal.pidfd_send_signal(
                        fd, signal.SIGTERM
                    )
                except ProcessLookupError:
                    pass

                if not exited(fd, 5000):
                    raise RuntimeError("Termination timed out")

            process.wait(timeout=1)

            if record.exists():
                validate_file(record)

                expected = (
                    f"{process.pid} {entry['identity']}"
                )

                if record.read_text().strip() != expected:
                    raise RuntimeError("PID record mismatch")

                record.unlink()

            print(f"[ROLLED BACK] {name}")

        except Exception as exc:
            failures += 1
            print(f"[WARNING] {name}: {exc}")

    print(f"Rollback failures: {failures}")


def health_check(name, command, expected=None):
    for _ in range(10):
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )

            valid = result.returncode == 0

            if expected is not None:
                valid = valid and (
                    result.stdout.strip() == expected
                )

            if valid:
                print(f"[HEALTHY] {name}")
                return

        except subprocess.TimeoutExpired:
            pass

        time.sleep(1)

    raise RuntimeError(f"{name} health check failed")


def interrupted(signum, frame):
    raise InterruptedError(f"Received signal {signum}")


def main():
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)

    try:
        print("[5/7] Starting lab servers...")

        start_server("http", [
            "-m", "http.server", "8000",
            "--bind", "127.0.0.1",
            "--directory", str(PROJECT / "lab/public"),
        ])

        start_server("https", ["lab/https_server.py"])
        start_server("dns", ["lab/dns_server.py"])
        start_server("waf", ["lab/waf_server.py"])

        start_server(
            "load_balancer",
            ["lab/load_balancer.py"]
        )

        print("[6/7] Checking server health...")

        curl = [
            "curl", "-q", "--noproxy", "*",
            "-fsS", "--max-time", "2",
        ]

        health_check(
            "HTTP",
            curl + ["http://127.0.0.1:8000/"]
        )

        health_check(
            "HTTPS",
            curl + [
                "--cacert", str(CERT),
                "https://127.0.0.1:8443/",
            ]
        )

        health_check(
            "DNS",
            [
                "dig", "@127.0.0.1",
                "-p", "5353", "reconx.test", "A",
                "+short", "+norecurse",
                "+time=1", "+tries=1",
            ],
            expected="127.0.0.1",
        )

        health_check(
            "WAF",
            curl + ["http://127.0.0.1:8080/"]
        )

        health_check(
            "Load-Balancer",
            curl + ["http://127.0.0.1:8081/"]
        )

        print("[7/7] Verifying managed processes...")

        for entry in STARTED:
            process = entry["process"]

            if exited(entry["fd"]):
                raise RuntimeError(
                    f"{entry['name']} is not running"
                )

            if start_time(process.pid) != entry["identity"]:
                raise RuntimeError(
                    f"{entry['name']} identity mismatch"
                )

        return 0

    except BaseException as exc:
        print(f"[ERROR] {exc}")

        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)

        rollback()
        return 1

    finally:
        for entry in STARTED:
            if entry["fd"] is not None:
                os.close(entry["fd"])


if __name__ == "__main__":
    sys.exit(main())
