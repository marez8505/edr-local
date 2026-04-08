#!/usr/bin/env bash
# EDR Local - Environment Setup Script
# Run this to set up the virtual environment without starting the server.
# Usage: ./setup_env.sh

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "[setup] EDR Local environment setup"

# Check Python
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
    echo "[ERROR] Python 3.8+ required."
    exit 1
fi

echo "[setup] Python: $($PYTHON --version)"

# Create venv
if [ ! -d "venv" ]; then
    "$PYTHON" -m venv venv
    echo "[setup] Virtual environment created."
fi

source venv/bin/activate

# Install deps
pip install -r backend/requirements.txt -q
echo "[setup] Dependencies installed."

# Create data/logs dirs
mkdir -p data logs
echo "[setup] Directories ready."

echo ""
echo "[setup] Setup complete! Run './start.sh' to start EDR Local."
