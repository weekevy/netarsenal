#!/usr/bin/env bash
# Read-only host tool check for netaresenal.
#
# Reports whether every external tool the project uses is present on this host.
# This script never installs anything, never calls sudo, and never changes the
# host. It does not print installation instructions: it only answers the
# question "is this tool available?".
#
#   ./scripts/check_tools.sh           # full report
#   ./scripts/check_tools.sh --quiet   # only report what is missing
#   ./scripts/check_tools.sh --json    # machine-readable report
#
# Exit status:
#   0  every required tool is present
#   1  at least one required tool is missing
#   2  invalid argument
#
# Optional tools only affect optional features (desktop popups, PMKID capture,
# fallback capture) and never change the exit status.
set -uo pipefail

QUIET=0
JSON=0

usage() {
  sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'
}

for arg in "$@"; do
  case "$arg" in
    -q|--quiet) QUIET=1 ;;
    --json) JSON=1 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "Unknown argument: $arg (try --help)" >&2
      exit 2
      ;;
  esac
done

# Colors are only emitted on an interactive terminal. NO_COLOR disables them,
# and JSON output is always plain. Empty strings keep the formatting identical
# when colors are off.
GREEN=""
RED=""
YELLOW=""
BOLD=""
DIM=""
RESET=""
if [[ "$JSON" -eq 0 && -t 1 && -z "${NO_COLOR:-}" ]]; then
  GREEN=$'\033[32m'
  RED=$'\033[31m'
  YELLOW=$'\033[33m'
  BOLD=$'\033[1m'
  DIM=$'\033[2m'
  RESET=$'\033[0m'
fi

# Resolve a tool the same way the Python code does: PATH first, then the
# privileged directories that are often absent from a desktop user's PATH.
resolve_tool() {
  local name="$1" path dir
  path="$(type -P "$name" 2>/dev/null || true)"
  if [[ -n "$path" && -x "$path" ]]; then
    printf '%s\n' "$path"
    return 0
  fi
  for dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    if [[ -x "$dir/$name" ]]; then
      printf '%s\n' "$dir/$name"
      return 0
    fi
  done
  return 1
}

TOTAL=0
FOUND=0
REQUIRED_MISSING=0
OPTIONAL_MISSING=0
JSON_ITEMS=()

# check <required|optional> <tool>...
check() {
  local level="$1"
  shift
  local tool path
  for tool in "$@"; do
    TOTAL=$((TOTAL + 1))
    if path="$(resolve_tool "$tool")"; then
      FOUND=$((FOUND + 1))
      if [[ "$JSON" -eq 1 ]]; then
        JSON_ITEMS+=("{\"tool\":\"$tool\",\"level\":\"$level\",\"ok\":true,\"path\":\"$path\"}")
      elif [[ "$QUIET" -eq 0 ]]; then
        printf '  %-16s %sOK%s      %s%s%s\n' "$tool" "$GREEN" "$RESET" "$DIM" "$path" "$RESET"
      fi
    else
      if [[ "$level" == "required" ]]; then
        REQUIRED_MISSING=$((REQUIRED_MISSING + 1))
      else
        OPTIONAL_MISSING=$((OPTIONAL_MISSING + 1))
      fi
      if [[ "$JSON" -eq 1 ]]; then
        JSON_ITEMS+=("{\"tool\":\"$tool\",\"level\":\"$level\",\"ok\":false,\"path\":null}")
      elif [[ "$level" == "required" ]]; then
        printf '  %-16s %sMISSING (required)%s\n' "$tool" "$RED" "$RESET"
      elif [[ "$QUIET" -eq 0 ]]; then
        printf '  %-16s %smissing (optional)%s\n' "$tool" "$YELLOW" "$RESET"
      fi
    fi
  done
}

# group <title> <required|optional> <tool>...
group() {
  local title="$1" level="$2"
  shift 2
  if [[ "$JSON" -eq 0 && "$QUIET" -eq 0 ]]; then
    printf '\n%s%s%s\n' "$BOLD" "$title" "$RESET"
  fi
  check "$level" "$@"
}

group "Runtime" required python3

group "Packet capture" required tshark dumpcap
group "Packet capture (Scapy fallback)" optional tcpdump

group "Network interfaces" required ip

group "Wi-Fi toolkit" required iw airodump-ng aireplay-ng aircrack-ng lsusb modinfo modprobe
group "Wi-Fi toolkit (extras)" optional airmon-ng nmcli xterm script xrandr xrdb gsettings fc-match

group "Evil Twin" required hostapd dnsmasq iptables
group "Evil Twin (extras)" optional hostapd-mana hcxdumptool hcxpcapngtool

group "Desktop alerts" optional notify-send

if [[ "$JSON" -eq 1 ]]; then
  printf '{"total":%d,"found":%d,"required_missing":%d,"optional_missing":%d,"tools":[%s]}\n' \
    "$TOTAL" "$FOUND" "$REQUIRED_MISSING" "$OPTIONAL_MISSING" "$(IFS=,; echo "${JSON_ITEMS[*]}")"
else
  printf '\n'
  if [[ "$REQUIRED_MISSING" -eq 0 ]]; then
    printf '%sAll required tools are present.%s %d/%d tools found' \
      "$GREEN" "$RESET" "$FOUND" "$TOTAL"
    if [[ "$OPTIONAL_MISSING" -gt 0 ]]; then
      printf ' %s(%d optional missing)%s' "$YELLOW" "$OPTIONAL_MISSING" "$RESET"
    fi
    printf '.\n'
  else
    printf '%s%d required tool(s) missing;%s %s%d optional tool(s) missing%s (%d/%d tools found).\n' \
      "$RED" "$REQUIRED_MISSING" "$RESET" \
      "$YELLOW" "$OPTIONAL_MISSING" "$RESET" \
      "$FOUND" "$TOTAL"
  fi
fi

if [[ "$REQUIRED_MISSING" -gt 0 ]]; then
  exit 1
fi
exit 0
