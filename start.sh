#!/usr/bin/env bash
# EDR Local - Start Script (Linux/macOS)
# Usage: ./start.sh
#        EDR_PORT=9000 ./start.sh   (custom port)

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "============================================"
echo " EDR Local — Endpoint Detection & Response"
echo "============================================"

# Check Python version
PYTHON=""
for cmd in python3 python; do
    if command -v "$cmd" &>/dev/null; then
        VER=$("$cmd" -c "import sys; print(sys.version_info[:2] >= (3,8))" 2>/dev/null)
        if [ "$VER" = "True" ]; then
            PYTHON="$cmd"
            break
        fi
    fi
done

if [ -z "$PYTHON" ]; then
    echo "[ERROR] Python 3.8+ is required but not found."
    echo "Install Python: https://www.python.org/downloads/"
    exit 1
fi

echo "[INFO] Using Python: $($PYTHON --version)"

# Create virtual environment if not present
if [ ! -d "venv" ]; then
    echo "[INFO] Creating virtual environment..."
    "$PYTHON" -m venv venv
fi

# Activate virtual environment
source venv/bin/activate

# Install/upgrade dependencies
echo "[INFO] Installing dependencies..."
pip install -r backend/requirements.txt -q --upgrade

# Set default port
PORT="${EDR_PORT:-8743}"
export EDR_PORT="$PORT"

echo "[INFO] Starting EDR Local on http://127.0.0.1:${PORT}"
echo "[INFO] Open your browser to: http://127.0.0.1:${PORT}"
echo "[INFO] Press Ctrl+C to stop."
echo "--------------------------------------------"

# Start the app
exec python backend/app.py
