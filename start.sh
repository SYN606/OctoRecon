#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# OctoRecon V2 - Virtualenv Setup & Launcher (Localhost or Network)
# ==============================================================================
# Usage:
#   ./start.sh                    # Setup venv + launch Web UI on localhost (127.0.0.1:8000)
#   ./start.sh --network          # Setup venv + launch Web UI on LAN (0.0.0.0:8000)
#   ./start.sh --port 9000        # Custom port
#   ./start.sh --setup-only       # Only create virtualenv and install dependencies
#   ./start.sh --test             # Run offline unit tests inside the virtualenv
#   ./start.sh --cli <args...>    # Run OctoRecon CLI inside the virtualenv
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

VENV_DIR="${VENV_DIR:-.venv}"
HOST=""
PORT=""
MODE="web"
REINSTALL=false
CLI_ARGS=()

print_usage() {
    cat <<'EOF'
OctoRecon V2 Setup & Launcher

Options:
  -l, --localhost     Bind web server to 127.0.0.1 (default)
  -n, --network       Bind web server to 0.0.0.0 (accessible on LAN / network)
  -H, --host <ip>     Bind web server to a specific host IP
  -p, --port <port>   Port to listen on (default: from config.json or 8000)
      --reinstall     Force reinstall of Python dependencies
      --setup-only    Create virtualenv, install dependencies, and exit
      --test          Run offline unit test suite and exit
      --cli ...       Pass remaining arguments to octorecon.py CLI
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -l|--localhost)
            HOST="127.0.0.1"
            shift
            ;;
        -n|--network|--lan)
            HOST="0.0.0.0"
            shift
            ;;
        -H|--host)
            HOST="$2"
            shift 2
            ;;
        -p|--port)
            PORT="$2"
            shift 2
            ;;
        --reinstall)
            REINSTALL=true
            shift
            ;;
        --setup-only)
            MODE="setup"
            shift
            ;;
        --test)
            MODE="test"
            shift
            ;;
        --cli)
            MODE="cli"
            shift
            CLI_ARGS=("$@")
            break
            ;;
        -h|--help)
            print_usage
            exit 0
            ;;
        *)
            echo "[!] Unknown option: $1"
            print_usage
            exit 1
            ;;
    esac
done

# 1. Locate Python 3.11+
PYTHON_BIN=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
        if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
            PYTHON_BIN="$candidate"
            break
        fi
    fi
done

if [[ -z "$PYTHON_BIN" ]]; then
    echo "[X] Python 3.11 or higher is required but was not found."
    exit 1
fi

echo "[*] Using Python: $($PYTHON_BIN --version)"

# 2. Create virtual environment if missing
if [[ ! -d "$VENV_DIR" ]] || [[ ! -x "$VENV_DIR/bin/python" && ! -x "$VENV_DIR/Scripts/python.exe" ]]; then
    echo "[*] Creating virtual environment in $VENV_DIR..."
    "$PYTHON_BIN" -m venv "$VENV_DIR"
fi

if [[ -x "$VENV_DIR/bin/python" ]]; then
    VENV_PY="$VENV_DIR/bin/python"
elif [[ -x "$VENV_DIR/Scripts/python.exe" ]]; then
    VENV_PY="$VENV_DIR/Scripts/python.exe"
else
    echo "[X] Failed to locate Python inside $VENV_DIR."
    exit 1
fi

# 3. Install / sync dependencies if requirements.txt changed or --reinstall was passed
REQ_STAMP="$VENV_DIR/.requirements.sha256"
CUR_HASH="$("$VENV_PY" -c "import hashlib; print(hashlib.sha256(open('requirements.txt','rb').read()).hexdigest())")"
PREV_HASH=""
if [[ -f "$REQ_STAMP" ]]; then
    PREV_HASH="$(cat "$REQ_STAMP")"
fi

if [[ "$REINSTALL" == true ]] || [[ "$CUR_HASH" != "$PREV_HASH" ]]; then
    echo "[*] Installing dependencies from requirements.txt..."
    if "$VENV_PY" -m pip --version >/dev/null 2>&1; then
        "$VENV_PY" -m pip install --upgrade pip --quiet
        "$VENV_PY" -m pip install -r requirements.txt
    elif command -v uv >/dev/null 2>&1; then
        uv pip install --python "$VENV_PY" -r requirements.txt
    else
        "$VENV_PY" -m ensurepip --upgrade
        "$VENV_PY" -m pip install --upgrade pip --quiet
        "$VENV_PY" -m pip install -r requirements.txt
    fi
    printf "%s" "$CUR_HASH" > "$REQ_STAMP"
    echo "[OK] Dependencies installed."
else
    echo "[OK] Virtualenv dependencies are up to date."
fi

# 4. Build Svelte frontend if source exists, bun is available, and template is missing
if [[ "$MODE" == "web" ]] && [[ ! -f "web/templates/index.html" ]] && [[ -d "web/frontend" ]] && command -v bun >/dev/null 2>&1; then
    echo "[*] Building Svelte frontend with Bun..."
    (cd web/frontend && bun install && bun run build)
fi

if [[ "$MODE" == "setup" ]]; then
    echo "[OK] Setup complete. Activate with: source $VENV_DIR/bin/activate"
    exit 0
fi

if [[ "$MODE" == "test" ]]; then
    exec "$VENV_PY" tests/test_offline_unit.py
fi

if [[ "$MODE" == "cli" ]]; then
    exec "$VENV_PY" octorecon.py "${CLI_ARGS[@]}"
fi

# 5. Resolve host/port from config.json when not explicitly overridden
if [[ -z "$HOST" ]]; then
    HOST="$("$VENV_PY" -c "import config; print(config.WEB_HOST)")"
fi
if [[ -z "$PORT" ]]; then
    PORT="$("$VENV_PY" -c "import config; print(config.WEB_PORT)")"
fi

# 6. Launch Web Dashboard
if [[ "$HOST" == "0.0.0.0" ]]; then
    exec "$VENV_PY" octorecon.py web --network --port "$PORT" --no-reload
else
    exec "$VENV_PY" octorecon.py web --host "$HOST" --port "$PORT"
fi
