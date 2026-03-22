#!/usr/bin/env bash
# ============================================================
#  Protective Push — Desktop App Installer
#  macOS & Linux
# ============================================================
set -e
CYAN='\033[0;36m'; GREEN='\033[0;32m'; RED='\033[0;31m'
YELLOW='\033[1;33m'; BOLD='\033[1m'; RESET='\033[0m'
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

echo -e "${CYAN}"
echo "  ╔══════════════════════════════════════════════════╗"
echo "  ║  Protective Push — Enterprise Security Platform  ║"
echo "  ║  Desktop Edition v2.0  |  Installer              ║"
echo "  ╚══════════════════════════════════════════════════╝"
echo -e "${RESET}"

ok()   { echo -e "  ${GREEN}[OK]${RESET}  $1"; }
warn() { echo -e "  ${YELLOW}[WARN]${RESET} $1"; }
err()  { echo -e "  ${RED}[ERR]${RESET}  $1"; exit 1; }
step() { echo -e "\n  ${BOLD}[$1]  $2${RESET}"; }

step "1/5" "Checking Python..."
command -v python3 &>/dev/null || err "Python3 not found. Install from https://python.org/downloads/"
PY=$(python3 --version 2>&1 | awk '{print $2}')
ok "Python $PY"

step "2/5" "Creating virtual environment..."
[ -d ".venv" ] && ok "Already exists" || { python3 -m venv .venv && ok "Created .venv"; }
source .venv/bin/activate

step "3/5" "Upgrading pip..."
pip install --upgrade pip -q && ok "pip up to date"

step "4/5" "Installing packages..."
pip install customtkinter -q && ok "customtkinter"
pip install psutil        -q && ok "psutil"
pip install requests      -q && ok "requests"
pip install pillow        -q && ok "pillow"

step "5/5" "Creating launchers..."

# launch.sh
cat > launch.sh << 'LAUNCH'
#!/usr/bin/env bash
cd "$(dirname "${BASH_SOURCE[0]}")"
source .venv/bin/activate
python app.py
LAUNCH
chmod +x launch.sh
ok "launch.sh"

# macOS .command (double-clickable)
if [[ "$OSTYPE" == "darwin"* ]]; then
    cat > "Protective Push.command" << 'CMD'
#!/usr/bin/env bash
cd "$(dirname "$0")"
source .venv/bin/activate
python app.py
CMD
    chmod +x "Protective Push.command"
    ok "Protective Push.command (double-click to open)"
fi

echo ""
echo -e "${GREEN}${BOLD}"
echo "  ╔══════════════════════════════════════════════════╗"
echo "  ║  INSTALLATION COMPLETE!                          ║"
echo "  ║                                                  ║"
echo "  ║  Start the app:                                  ║"
echo "  ║    bash launch.sh                                ║"
if [[ "$OSTYPE" == "darwin"* ]]; then
echo "  ║    Double-click 'Protective Push.command'         ║"
fi
echo "  ║                                                  ║"
echo "  ║  Opens as a real desktop window — no browser!    ║"
echo "  ╚══════════════════════════════════════════════════╝"
echo -e "${RESET}"

read -rp "  Launch now? (y/n): " L
[[ "$L" =~ ^[Yy]$ ]] && bash launch.sh
