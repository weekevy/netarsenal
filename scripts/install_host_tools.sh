#!/usr/bin/env bash
# Install and check the host tools netaresenal needs for capture.
#
# Packet capture, monitor mode, channel control, and desktop notifications
# depend on host packages. Run this once on the machine that owns the network
# adapter, normally through the top-level installer (`./install.sh`):
#
#   sudo ./scripts/install_host_tools.sh            # install + fix permissions
#   ./scripts/install_host_tools.sh --check         # report only, no sudo
#
# Supported package managers: apt (Debian/Ubuntu), dnf (Fedora/RHEL),
# pacman (Arch), zypper (openSUSE).
set -euo pipefail

REQUIRED_TOOLS=(tshark dumpcap tcpdump)
OPTIONAL_TOOLS=(iw airmon-ng notify-send)
CHECK_ONLY=0

for arg in "$@"; do
  case "$arg" in
    --check) CHECK_ONLY=1 ;;
    -h|--help)
      sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg (try --help)" >&2
      exit 2
      ;;
  esac
done

have() {
  command -v "$1" >/dev/null 2>&1
}

missing=()
for tool in "${REQUIRED_TOOLS[@]}" "${OPTIONAL_TOOLS[@]}"; do
  have "$tool" || missing+=("$tool")
done

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  echo "Host capture tools"
  for tool in "${REQUIRED_TOOLS[@]}"; do
    if have "$tool"; then
      printf '  %-12s %s\n' "$tool" "OK ($(command -v "$tool"))"
    else
      printf '  %-12s %s\n' "$tool" "MISSING (required)"
    fi
  done
  for tool in "${OPTIONAL_TOOLS[@]}"; do
    if have "$tool"; then
      printf '  %-12s %s\n' "$tool" "OK ($(command -v "$tool"))"
    else
      printf '  %-12s %s\n' "$tool" "missing (optional)"
    fi
  done
  if [[ "${#missing[@]}" -gt 0 ]]; then
    required_missing=0
    for tool in "${REQUIRED_TOOLS[@]}"; do
      have "$tool" || required_missing=1
    done
    echo
    if [[ "$required_missing" -eq 1 ]]; then
      echo "Install the required tools with: sudo ./scripts/install_host_tools.sh"
    else
      echo "Optional tools are missing; install them with:"
      echo "  sudo ./scripts/install_host_tools.sh"
    fi
  fi
  # Optional tools do not fail the check.
  for tool in "${REQUIRED_TOOLS[@]}"; do
    have "$tool" || exit 1
  done
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  if ! have sudo; then
    echo "This script needs root. Re-run as root or install sudo." >&2
    exit 1
  fi
  SUDO="sudo"
else
  SUDO=""
fi

install_debian() {
  echo "wireshark-common wireshark-common/install-setuid boolean true" \
    | ${SUDO} debconf-set-selections
  ${SUDO} apt-get update
  ${SUDO} DEBIAN_FRONTEND=noninteractive apt-get install -y \
    tshark tcpdump libpcap-dev libcap2-bin acl iw aircrack-ng libnotify-bin
}

install_fedora() {
  ${SUDO} dnf install -y \
    wireshark-cli tcpdump libpcap-devel libcap acl iw aircrack-ng libnotify
}

install_arch() {
  ${SUDO} pacman -Sy --needed --noconfirm \
    wireshark-cli tcpdump libpcap libcap acl iw aircrack-ng libnotify
}

install_suse() {
  ${SUDO} zypper --non-interactive refresh
  ${SUDO} zypper --non-interactive install \
    wireshark tcpdump libpcap-devel libcap-progs acl iw aircrack-ng libnotify-tools
}

detect_installer() {
  for manager in apt-get dnf pacman zypper; do
    if have "$manager"; then
      printf '%s\n' "$manager"
      return 0
    fi
  done
  return 1
}

MANAGER="$(detect_installer || true)"
case "$MANAGER" in
  apt-get) echo "Installing host tools with apt..."; install_debian ;;
  dnf) echo "Installing host tools with dnf..."; install_fedora ;;
  pacman) echo "Installing host tools with pacman..."; install_arch ;;
  zypper) echo "Installing host tools with zypper..."; install_suse ;;
  *)
    cat >&2 <<'EOF'
Unsupported distribution/package manager.

Install these packages with your package manager, then re-run:
  * Wireshark CLI (tshark + dumpcap)
  * tcpdump + libpcap
  * libcap (setcap) + acl (setfacl)
  * iw + aircrack-ng (monitor mode)
  * libnotify (desktop notifications, optional)
EOF
    exit 1
    ;;
esac

find_dumpcap() {
  local candidate
  for candidate in "$(command -v dumpcap || true)" \
    /usr/bin/dumpcap /usr/sbin/dumpcap /usr/local/bin/dumpcap; do
    if [[ -n "$candidate" && -f "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

if id -u wireshark >/dev/null 2>&1 && [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  ${SUDO} usermod -aG wireshark "${SUDO_USER}"
  echo "Added ${SUDO_USER} to the wireshark group."
fi

DUMPCAP="$(find_dumpcap || true)"
if [[ -z "$DUMPCAP" ]]; then
  echo "dumpcap was not found; install the Wireshark CLI package and retry." >&2
  exit 1
fi

SETCAP="$(command -v setcap || true)"
if [[ -z "$SETCAP" && -x /usr/sbin/setcap ]]; then
  SETCAP=/usr/sbin/setcap
fi
if [[ -n "$SETCAP" && -x "$SETCAP" ]]; then
  ${SUDO} "$SETCAP" cap_net_raw,cap_net_admin=eip "$DUMPCAP"
  echo "Granted capture capabilities to $DUMPCAP"
else
  echo "WARNING: setcap was not found; live capture will fail." >&2
fi

# Wireshark ships dumpcap as root:wireshark mode 0750. Keep that restriction
# and grant the invoking user immediate access with an ACL, without requiring
# a logout/login cycle.
if command -v setfacl >/dev/null 2>&1 && [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  ${SUDO} setfacl -m "u:${SUDO_USER}:r-x" "$DUMPCAP" || true
fi

if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  if ${SUDO} -u "${SUDO_USER}" test -x "$DUMPCAP"; then
    echo "Capture permission OK for ${SUDO_USER}."
  else
    echo "WARNING: ${SUDO_USER} still cannot execute $DUMPCAP." >&2
    echo "Log out and back in after the wireshark group change, then retry." >&2
  fi
fi

echo
echo "Host tools installed. Verify with:"
echo "  make doctor"
echo "  netaresenal interfaces"
echo "  netaresenal validate --offline"
echo
echo "Monitor mode is host-only:"
echo "  sudo netaresenal monitor-mode <wifi-interface>"
echo "Then start the analyzer:"
echo "  netaresenal run          # foreground"
echo "  make install-service     # headless under systemd"
