#!/usr/bin/env bash
# One-command native installer for netaresenal.
#
# Installs the host capture/wireless tools, creates the project virtualenv, and
# installs netaresenal in editable mode. No Docker, no container runtime.
#
#   ./install.sh              # host tools + venv + runtime deps
#   ./install.sh --dev        # also install test/lint/typecheck tooling
#   ./install.sh --no-tools   # skip the sudo host-tool step
#   ./install.sh --check      # report what is present, change nothing
#
# Run it as your normal user: the script only calls sudo for the host tools.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

INSTALL_TOOLS=1
DEV_DEPS=0
CHECK_ONLY=0

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

for arg in "$@"; do
  case "$arg" in
    --no-tools) INSTALL_TOOLS=0 ;;
    --dev) DEV_DEPS=1 ;;
    --check) CHECK_ONLY=1 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "Unknown argument: $arg (try --help)" >&2
      exit 2
      ;;
  esac
done

have() { command -v "$1" >/dev/null 2>&1; }

# When the script is launched through sudo, run the venv/pip steps as the
# invoking user so the checkout is not left root-owned.
RUN_AS=()
if [[ "${EUID}" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  RUN_AS=(sudo -u "${SUDO_USER}" -H)
  RUN_USER="${SUDO_USER}"
elif [[ "${EUID}" -eq 0 ]]; then
  RUN_USER="root"
  echo "warning: running as root; .venv will be owned by root." >&2
else
  RUN_USER="$(id -un)"
fi

run_as_user() {
  if [[ "${#RUN_AS[@]}" -gt 0 ]]; then
    "${RUN_AS[@]}" "$@"
  else
    "$@"
  fi
}

PYTHON="${PYTHON:-python3}"
if ! have "$PYTHON"; then
  echo "error: $PYTHON was not found. Install Python 3.11+ and retry." >&2
  exit 1
fi

if ! "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "error: netaresenal needs Python 3.11 or newer; found $("$PYTHON" --version 2>&1)." >&2
  exit 1
fi

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  echo "netaresenal installer check"
  echo "  python      $("$PYTHON" --version 2>&1)"
  for tool in tshark dumpcap tcpdump iw airmon-ng notify-send; do
    if have "$tool"; then
      printf '  %-12s OK (%s)\n' "$tool" "$(command -v "$tool")"
    else
      printf '  %-12s missing\n' "$tool"
    fi
  done
  if [[ -d .venv ]]; then
    echo "  venv        present (.venv)"
  else
    echo "  venv        missing (run ./install.sh)"
  fi
  exit 0
fi

echo "==> Installing host capture/wireless tools"
if [[ "${INSTALL_TOOLS}" -eq 1 ]]; then
  if [[ "${EUID}" -eq 0 ]]; then
    if ! ./scripts/install_host_tools.sh; then
      echo "warning: host tool installation failed; install tshark/dumpcap manually." >&2
    fi
  elif have sudo; then
    if ! sudo ./scripts/install_host_tools.sh; then
      echo "warning: host tool installation failed; install tshark/dumpcap manually." >&2
    fi
  else
    echo "warning: sudo not found; skipping host tools. Install tshark/dumpcap manually." >&2
  fi
else
  echo "    skipped (--no-tools)"
fi

echo "==> Creating virtualenv (.venv)"
if [[ ! -d .venv ]]; then
  run_as_user "$PYTHON" -m venv .venv
fi

PIP_TARGET="."
if [[ "${DEV_DEPS}" -eq 1 ]]; then
  PIP_TARGET=".[dev]"
fi

echo "==> Installing netaresenal ($PIP_TARGET)"
run_as_user .venv/bin/python -m pip install --upgrade pip
run_as_user .venv/bin/python -m pip install -e "$PIP_TARGET"
touch .venv/.installed

echo
echo "==> Host check"
run_as_user .venv/bin/netaresenal doctor || true

cat <<'EOF'

netaresenal is installed. Next steps:
  .venv/bin/netaresenal setup      # guided .env + config/config.yaml
  .venv/bin/netaresenal shell      # interactive shell
  .venv/bin/netaresenal run        # headless monitor
  make install-service             # optional: run headless under systemd

Activate the venv to drop the path prefix:
  source .venv/bin/activate
EOF
