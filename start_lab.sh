#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="/tmp/reconx-lab"
PYTHON="$PROJECT_DIR/venv/bin/python"
CERT="$LAB_DIR/cert.pem"
KEY="$LAB_DIR/key.pem"
LOG_DIR="$LAB_DIR/logs"
PID_DIR="$LAB_DIR/pids"

fail() {
    echo "[ERROR] $*" >&2
    exit 1
}

echo "=========================================="
echo "       ReconX Lab Manager v2.3.0"
echo "       Authorized Local Lab Only"
echo "=========================================="

cd "$PROJECT_DIR"

echo "[1/7] Checking dependencies..."

[[ -x "$PYTHON" ]] ||
    fail "Virtual environment not found."

for cmd in openssl curl ss dig flock stat; do
    command -v "$cmd" >/dev/null ||
        fail "Missing dependency: $cmd"
done

for file in \
    lab/process_manager.py \
    lab/https_server.py \
    lab/dns_server.py \
    lab/waf_server.py \
    lab/load_balancer.py \
    lab/public/index.html
do
    [[ -f "$file" ]] ||
        fail "Missing file: $file"
done

"$PYTHON" - <<'PY'
import os
import signal

fd = os.pidfd_open(os.getpid())

try:
    signal.pidfd_send_signal(fd, 0)
finally:
    os.close(fd)

print("[OK] Linux pidfd support available.")
PY

echo "[2/7] Checking runtime directory..."

[[ ! -L "$LAB_DIR" ]] ||
    fail "Unsafe runtime directory."

if [[ ! -e "$LAB_DIR" ]]; then
    mkdir -m 700 "$LAB_DIR"
fi

[[ -d "$LAB_DIR" && -O "$LAB_DIR" ]] ||
    fail "Invalid runtime directory ownership."

[[ "$(stat -c '%a' "$LAB_DIR")" == "700" ]] ||
    fail "Runtime directory must have mode 700."

LOCK="$LAB_DIR/manager.lock"

[[ ! -L "$LOCK" ]] ||
    fail "Unsafe lock path."

if [[ -e "$LOCK" ]]; then
    [[ -f "$LOCK" && -O "$LOCK" ]] ||
        fail "Invalid lock file."

    [[ "$(stat -c '%h' "$LOCK")" == "1" ]] ||
        fail "Unexpected lock hard link."
fi

exec 9>>"$LOCK"

flock -n 9 ||
    fail "Another lab manager is running."

echo "[3/7] Checking port availability..."

for port in 8000 8443 8080 8081; do
    if [[ -n "$(ss -H -ltn "sport = :$port")" ]]; then
        fail "TCP port $port is already in use."
    fi
done

if [[ -n "$(ss -H -lun 'sport = :5353')" ]]; then
    fail "UDP port 5353 is already in use."
fi

for dir in "$LOG_DIR" "$PID_DIR"; do
    [[ ! -L "$dir" ]] ||
        fail "Unsafe runtime directory: $dir"

    mkdir -p "$dir"

    [[ -d "$dir" && -O "$dir" ]] ||
        fail "Invalid directory ownership: $dir"

    chmod 700 "$dir"
done

if compgen -G "$PID_DIR/*.pid" >/dev/null; then
    fail "Existing PID records found. Review before restarting."
fi

echo "[4/7] Preparing SSL certificate..."

for file in "$CERT" "$KEY"; do
    [[ ! -L "$file" ]] ||
        fail "Unsafe certificate or key path."

    if [[ -e "$file" ]]; then
        [[ -f "$file" && -O "$file" ]] ||
            fail "Invalid certificate or key ownership."

        [[ "$(stat -c '%h' "$file")" == "1" ]] ||
            fail "Unexpected certificate hard link."
    fi
done

if [[ ! -e "$CERT" && ! -e "$KEY" ]]; then

    openssl req -x509 -nodes -newkey rsa:2048 \
        -keyout "$KEY" \
        -out "$CERT" \
        -days 365 \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1"

    echo "[OK] New lab certificate generated."

elif [[ -f "$CERT" && -f "$KEY" ]]; then

    openssl x509 -in "$CERT" \
        -noout -checkend 86400 ||
        fail "Certificate expired or expires within 24 hours."

    echo "[OK] Existing certificate reused."

else
    fail "Incomplete certificate pair. Manual review required."
fi

chmod 600 "$KEY"
chmod 644 "$CERT"

"$PYTHON" - "$CERT" "$KEY" <<'PY'
import ssl
import sys

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])

print("[OK] Certificate and private key match.")
PY

"$PYTHON" -u lab/process_manager.py

echo
echo "=========================================="
echo "       ReconX Lab Started Successfully"
echo "=========================================="
echo "HTTP          : 127.0.0.1:8000"
echo "HTTPS         : 127.0.0.1:8443"
echo "DNS           : 127.0.0.1:5353"
echo "WAF           : 127.0.0.1:8080"
echo "Load Balancer : 127.0.0.1:8081"
echo
echo "Logs: $LOG_DIR"
echo "PID Records: $PID_DIR"
echo "Scope: Authorized Local Lab"
echo "=========================================="
