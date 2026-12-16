# netaresenal

**LLM-assisted network security monitoring for networks you own or administer.**

netaresenal captures traffic with `tshark` (Scapy fallback), runs seven
deterministic detectors over a rolling window, asks a local or remote LLM to
explain suspicious events, stores everything in SQLite/JSONL, and pushes
alerts to Telegram, Discord, or the desktop.

> **Authorized use only.** This tool is for monitoring networks you own or are
> explicitly authorized to administer. Do not deploy it on third-party
> networks, and do not use it to intercept traffic you have no legal right to
> inspect. See [SECURITY.md](SECURITY.md) for the full notice.

---

## Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Host requirements at a glance](#host-requirements-at-a-glance)
- [Quickstart](#quickstart)
- [Running as a service (systemd)](#running-as-a-service-systemd)
- [Interactive shell](#interactive-shell)
- [Evil Twin (authorized testing only)](#evil-twin-authorized-testing-only)
- [CLI reference](#cli-reference)
- [Shell commands](#shell-commands)
- [Configuration](#configuration)
- [Detection logic](#detection-logic)
- [LLM output contract](#llm-output-contract)
- [Pipeline flow](#pipeline-flow)
- [Replay fixtures](#replay-fixtures)
- [Adding a detector](#adding-a-detector)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Security and privacy](#security-and-privacy)
- [Project layout](#project-layout)
- [License](#license)

---

## Overview

| Capability | Implementation |
|---|---|
| Capture | `tshark -T ek` streaming subprocess, Scapy `AsyncSniffer` fallback |
| Detection | `port_scan`, `dns_tunnel`, `arp_spoof`, `traffic_spike`, `wifi_deauth`, `router_admin`, `beaconing` |
| Analysis | Ollama, OpenAI, Anthropic Claude, DeepSeek, or any OpenAI-compatible endpoint |
| Alerts | Telegram Bot API, Discord webhook, desktop notifications |
| Storage | SQLite (`data/netaresenal.db`) + append-only JSONL (`data/events.jsonl`) |
| Control shell | Single `prompt_toolkit` REPL with completion and history; bettercap-style commands |
| Active Wi-Fi test | Authorized Evil Twin orchestration with a dual-adapter requirement, captive portal, and optional PMKID capture |
| Setup | Guided `setup` command inside the same shell; no separate wizard or menu |
| Packaging | Standard `pyproject.toml` venv, `install.sh`, and an optional systemd unit |
| Tests | `pytest` with mocked HTTP transports and fixture packets |

The detectors are deterministic and run first. The LLM is an **enrichment**
layer: it never decides whether an event exists, and a provider outage never
stops monitoring. If the LLM is disabled, unreachable, or returns malformed
JSON, netaresenal falls back to a conservative heuristic analysis.

---

## Architecture

```text
                         ┌─────────────────────────────┐
                         │  tshark -T ek / Scapy       │
                         │  (live capture or pcap)     │
                         └──────────────┬──────────────┘
                                        │ JSON lines
                                        ▼
                         ┌─────────────────────────────┐
                         │  Packet parser              │
                         │  capture/packet_parser.py   │
                         └──────────────┬──────────────┘
                                        │ Packet dataclass
                                        ▼
                         ┌─────────────────────────────┐
                         │  Rolling window             │
                         │  capture.window_seconds     │
                         └──────────────┬──────────────┘
                                        │
             ┌──────────────────────────┼──────────────────────────┐
             ▼                          ▼                          ▼
     ┌───────────────┐          ┌───────────────┐          ┌───────────────┐
     │ port_scan     │          │ dns_tunnel    │          │ arp_spoof     │
     └───────┬───────┘          └───────┬───────┘          └───────┬───────┘
             │                          │                          │
             └──────────────┬───────────┴───────────┬──────────────┘
                            ▼                       ▼
                    ┌───────────────┐       ┌───────────────┐
                    │ traffic_spike │       │ Event objects │
                    └───────┬───────┘       └───────┬───────┘
                            └───────────┬───────────┘
                                        ▼
                         ┌─────────────────────────────┐
                         │  LLM analysis (optional)    │
                         │  Ollama/OpenAI/Claude/      │
                         │  DeepSeek/custom + validate │
                         └──────────────┬──────────────┘
                                        │
             ┌──────────────────────────┼──────────────────────────┐
             ▼                          ▼                          ▼
     ┌───────────────┐          ┌───────────────┐          ┌───────────────┐
     │ SQLite + JSONL│          │ Telegram      │          │ Discord /     │
     │ persistence   │          │               │          │ desktop       │
     └───────────────┘          └───────────────┘          └───────────────┘
```

The pipeline is deliberately one-directional. Detectors are pure-ish given a
packet window; the LLM cannot mutate detector state; alert failures are logged
and do not interrupt capture.

---

## Host requirements at a glance

netaresenal runs natively on the host; there is no container path. Capture
needs `CAP_NET_RAW`/`CAP_NET_ADMIN` (or membership in the `wireshark` group),
the interactive shell needs a real TTY, and monitor mode / the Evil Twin module
need the host kernel, the wireless stack, and `sudo`.

| Piece | Needs |
|---|---|
| Headless analyzer (`netaresenal run`) | `tshark`/`dumpcap`, capture privileges |
| Interactive shell | a TTY and the project virtualenv |
| Guided `setup` | a TTY; writes `.env` and `config/config.yaml` |
| Monitor mode, channel control, driver rebind | `iw`/`airmon-ng` and root |
| Evil Twin (`netaresenal evil-twin`) | two adapters, `hostapd`, `dnsmasq`, `aireplay-ng`, `iptables`, root |
| Desktop notifications | `notify-send` and a desktop session |
| Local LLM (optional) | Ollama on `localhost:11434` |

Rule of thumb: **capture and analysis are userspace; adapter, driver, and
firewall control need root on the host.**

---

## Quickstart

Use the native path: it is the only path for the interactive shell, monitor
mode, desktop notifications, and the Evil Twin module.

### Requirements

- Python 3.11+
- Linux; live capture needs packet-capture privileges
- Host tools: `tshark`/`dumpcap`, `tcpdump`, `iw`, `aircrack-ng` (Wi-Fi),
  `libnotify` (desktop alerts)

### Install

```bash
git clone <your-fork-url> netaresenal
cd netaresenal

# host tools + venv + netaresenal, then a doctor report
./install.sh

# optional: also install test/lint/typecheck tooling
./install.sh --dev
```

`./install.sh` installs the distro packages (`tshark`, `dumpcap`, `tcpdump`,
`iw`, `aircrack-ng`, `libnotify`), sets capture capabilities and an ACL for
your user, creates `.venv`, and installs netaresenal in editable mode. Run it
as your normal user; it calls `sudo` only for the host-tool step. Use
`--check` to report without changing anything, or `--no-tools` if the host
packages are already installed.

If you prefer to do it by hand:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"

# Debian/Ubuntu, Fedora, Arch, openSUSE; installs tools + dumpcap ACL
sudo ./scripts/install_host_tools.sh
make doctor
```

Run everything from this checkout:

```bash
make setup          # guided setup -> .env + config/config.yaml, then the shell
make run            # interactive shell
make run-headless   # monitor without the shell
make doctor         # host tool/permission check
```

`netaresenal setup` opens the interactive shell and starts the guided setup.
`netaresenal run` never prompts: if the provider configuration is missing it
fails with instructions, which keeps scripts, CI, and systemd non-blocking.

### Capture privileges

`tshark` needs `CAP_NET_RAW`/`CAP_NET_ADMIN` (or membership in the `wireshark`
group). The install script sets capabilities on `dumpcap` and an ACL for your
user:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v dumpcap)"
```

Do not run the whole agent as root unless your environment requires it.

---

## Running as a service (systemd)

For an always-on monitor, install the bundled unit. It runs
`netaresenal run` as your user from the checkout, restarts on failure, and
grants only `CAP_NET_RAW`/`CAP_NET_ADMIN`.

```bash
make install-service      # writes /etc/systemd/system/netaresenal.service
systemctl status netaresenal
journalctl -u netaresenal -f
make uninstall-service    # stop and remove the unit
```

Configure `.env` and `config/config.yaml` first (`netaresenal setup`), because
`netaresenal run` never prompts. The unit writes SQLite/JSONL under `data/` in
the checkout.

---

## Interactive shell

`make run`, `netaresenal shell`, or `netaresenal config` opens a single terminal
prompt. The old full-screen TUI and questionary menus are gone: this is a
bettercap-style REPL with `prompt_toolkit` completion and history (stored in
`~/.netaresenal_history`). It uses `rich` for tables and colors but never takes
over the screen.

```bash
$ netaresenal shell
netaresenal 0.3.0  ·  signal, not noise.
Type help for commands, quit to exit.
netaresenal > wifi
wifi — Monitor mode, access-point scans, deauth, handshakes, and pcaps.
  status      Report adapter, driver, mode, and tools.
  setup       Check adapter, switch driver, release NetworkManager, toggle monitor.
  install     List missing Wi-Fi tools and install hints.
  scan        Scan for nearby networks in a live airodump-ng window.
  list        Show the access points from the last scan.
  target      Select an access point from the last scan.   usage: target <bssid|ssid|n>
  ...
Type `exit` to return to the main menu, or `help <command>` for usage.
netaresenal/wifi > scan
  (airodump-ng opens in a large xterm window on the right)
netaresenal/wifi > exit
netaresenal > monitor
netaresenal/monitor > run
```

The prompt starts at the **main menu**. Typing a module name enters that
module's directory: the prompt changes to `netaresenal/<module>` and only that
module's commands are listed and accepted. `exit` (or `back`) returns to the
main menu. Commands can still be run one-shot from the main menu, for example
`config get capture.interface` or `wifi scan`.

| Module | Commands inside |
|---|---|
| `agent` | `ask <question>`, `incidents [minutes]`, `report [minutes]`, `status`, `tools` (type a question directly to chat) |
| `wifi` | `status`, `setup [interface [<name>] \| driver [preferred\|fallback\|<name>] \| monitor on\|off]`, `install`, `scan [s]`, `list`, `target <bssid\|ssid\|n>`, `kick [n]`, `handshake [s]`, `wpscrack [wordlist]`, `pcap [s]`, `channel <n>`, `restore` |
| `sniff` (`sniffing`, `capture`) | `on [filter]`, `off`, `status`, `stats`, `pause`, `resume`, `filter <bpf>`, `reset`, `packets [s]`, `traffic [s]`, `interfaces`, `replay <file>` |
| `monitor` | `run`, `start`, `stop`, `restart`, `status`, `events`, `ticker on\|off` |
| `config` | `set`, `get`, `show`, `save`, `reload`, `setup` |
| `detectors` | `list`, `on <name>`, `off <name>` |
| `alerts` | `list`, `on <name>`, `off <name>`, `test [severity]` |
| `providers` | `list`, `check` |
| `diagnostics` | `validate`, `doctor` |

Main-menu globals: `help`, `version`, `status`, `clear`, `quit` (`exit`).

The prompt is Metasploit-style: `netaresenal > ` at the main menu and
`netaresenal/wifi > ` inside a module, with the current directory in red.
Module and command names are bold, warnings are yellow, and
`clear` wipes both the screen and the scrollback and leaves a blank screen with
just the prompt; it does not reprint the module listing or help text.

Ctrl+C never closes the shell: at the prompt it prints a reminder to type
`exit` to leave the current module or `quit` to close the shell. Set
`NO_COLOR=1` to disable colors.

### Live packet sniffing

The `sniff` module can stream packets continuously in the background while you
keep typing commands, similar to bettercap. Counters keep running even while
the display is paused.

```text
netaresenal > sniff
netaresenal/sniff > on                      # stream on capture.interface
netaresenal/sniff > on tcp port 443         # start with a BPF filter
netaresenal/sniff > on all                  # no filter (every frame tshark sees)
netaresenal/sniff > status                  # interface, uptime, rate, counters
netaresenal/sniff > stats                   # protocol mix and top talkers
netaresenal/sniff > pause                   # stop printing; keep counting
netaresenal/sniff > resume
netaresenal/sniff > filter host 10.0.0.5    # change the filter (restarts capture)
netaresenal/sniff > filter all              # clear the filter
netaresenal/sniff > reset                   # zero counters without stopping
netaresenal/sniff > off                     # stop the background capture
```

The interface comes from `capture.interface` (change it with
`set capture.interface wlan1`). `packets [seconds]` and `traffic [seconds]`
remain one-shot samples.

### Defensive agent (read-only)

The `agent` module answers questions about telemetry the monitor has already
stored: events, correlated incidents, flow summaries, and draft reports. It is
read-only by design. It cannot block traffic, run scans, capture packets, or
execute shell commands, and the policy engine rejects any tool outside the
read-only profile.

```text
netaresenal > agent
netaresenal/agent > what happened on 10.0.0.66 in the last hour?
netaresenal/agent > incidents 1440
netaresenal/agent > report 1440
netaresenal/agent > status
```

Type free text inside the module to chat; unknown words are sent to the agent
instead of producing a command error. The same operations are available
headlessly:

```bash
netaresenal agent "summarize the last hour"
netaresenal agent --incidents --minutes 1440
netaresenal agent --report --minutes 1440 --json
```

The agent reasons over SQLite, so start the monitor (`monitor run`) first. If no
LLM provider is configured or the provider is unreachable, it falls back to a
deterministic local evidence summary and says so. Every proposal, tool call, and
answer is written to the hash-chained audit log at `agent.audit_path`
(`data/agent_audit.jsonl` by default).

### Wi-Fi toolkit

The `wifi` module is a Python port of the active Wi-Fi workflow: adapter and
driver checks, NetworkManager release, monitor mode, passive scans, deauth,
WPA handshake capture, wordlist cracking, and pcap capture. Run the shell as
root (`sudo netaresenal shell`) or let the interactive `sudo` prompt appear.

```text
netaresenal > wifi
netaresenal/wifi > setup                      # full adapter/driver/monitor setup
netaresenal/wifi > setup driver fallback      # switch kernel driver
netaresenal/wifi > setup monitor off          # leave monitor mode
netaresenal/wifi > install                    # missing tools + install hints
netaresenal/wifi > scan 15                    # list nearby access points
netaresenal/wifi > target AA:BB:CC:DD:EE:FF  # select one (BSSID, SSID, or row number)
netaresenal/wifi > kick 20                    # deauth all clients
netaresenal/wifi > handshake 60               # capture a WPA handshake
netaresenal/wifi > wpscrack /usr/share/wordlists/rockyou.txt
netaresenal/wifi > pcap 30                    # save traffic for the selected AP
netaresenal/wifi > restore                    # back to managed mode
```

`setup` owns the adapter settings: run it with no arguments for the full
driver + NetworkManager + monitor-mode preparation, `setup driver` to inspect
the current driver, `setup driver preferred|fallback|<name>` to switch it, and
`setup monitor on|off` to toggle monitor mode. `install` lists missing tools
and their install hints without changing anything.

`wpscrack` merges the old crack/brute steps: it reuses a handshake already
captured for the selected AP, or captures one first, then runs `aircrack-ng`
with the given wordlist. Captures, handshakes, and crack logs are written under
`captures/` (override with `NETARESENAL_WIFI_OUTDIR`). Wordlists ending in
`.gz` are decompressed automatically. `restore` also runs on shell exit when
monitor mode was enabled by the toolkit.

`scan`, `kick`, `handshake`, `pcap`, and `wpscrack` open a medium `xterm`
window docked to the right edge of the screen, using the desktop's monospace
font, so you can watch `airodump-ng`, `aireplay-ng`, and `aircrack-ng` work
live. Tools run on a pseudo-terminal inside the window, so `airodump-ng`'s live
table renders instead of being buffered or hidden by a pipe. Auto-detected
fonts are capped at 11 pt to keep the window compact. The window stays open for
a few seconds after the tool exits so its final output is readable, and the
shell then prints the parsed result. Override the font with
`NETARESENAL_WIFI_XTERM_FONT="Family 12"`. On a headless host, or when `xterm`
is unavailable, they fall back to silent capture; force that behavior with
`NETARESENAL_WIFI_XTERM=0`.

Only use these active attacks on networks you own or are authorized to test.

The monitor runs as a child process (`python -m netaresenal.cli run`), so the
prompt stays responsive. `stop` and `restart` control it cleanly. `ticker on`
streams new SQLite findings into the terminal, and `events` renders a table of
recent detector alerts and LLM review findings.

Settings are dotted keys. `Tab` completes command names, sections, detector
names, alert channels, and common setting keys. `save` writes `config.yaml` and
`.env`; nothing is persisted until you run it.

The Capture view (`interfaces`) lists only physical interfaces: the laptop
Ethernet/Wi-Fi adapters plus USB-backed adapters. Loopback, bridge interfaces,
veth pairs, and VPN tunnels are hidden. USB adapters are detected through sysfs
and show their vendor/product names, for example `wlx... · USB: Realtek
802.11n NIC`. The same information is available from `netaresenal interfaces`
(`--all` shows virtual interfaces too).

**A note on visibility:** a Wi-Fi adapter in *managed* mode (the default) only
hands the kernel your own unicast traffic plus broadcasts such as ARP and DHCP.
That means detectors "only see what you do", not what other devices are doing.
netaresenal warns about this in `status` and in `netaresenal validate --offline`.
To monitor the whole segment, use `wifi setup monitor on` (or
`netaresenal monitor-mode <iface>`), or capture on a wired/mirrored (SPAN)
interface.

**RTL8188EUS adapters** (TP-Link TL-WN722N v2/v3 and similar) ship with the
in-tree `rtl8xxxu` driver, which does not expose monitor mode. The monitor-mode
helper detects this and automatically rebinds the USB device to the `8188eu`
driver before switching to monitor mode, so monitor mode works without manual
driver juggling. The driver stays on `8188eu` afterward.

> **Stability warning:** rebinding the driver (and monitor mode itself) can hang
> the kernel on some RTL8188EUS adapters, requiring a reboot. Save your work
> first, and prefer a dedicated adapter rather than your primary Wi-Fi link.

After entering monitor mode (or running `wifi setup`), `wifi scan` runs
`airodump-ng` for a few seconds (passive beacon listening) and lists nearby
networks with SSID, channel, BSSID, and signal. Lock the adapter to one channel
with `wifi channel <n>` — a monitor-mode radio listens to a single channel at a
time, so this targets the network you actually want to watch.

Monitor mode does not survive a reboot or a new shell session. Wi-Fi commands
re-enable it automatically from the saved adapter instead of asking you to run
setup again, and they use another adapter that is already in monitor mode if
one is present.

`wifi setup interface` lists every available adapter with its wireless/monitor
state and asks which one to use; `wifi setup interface <name>` selects one
directly. The guided `setup` prompt asks for the capture, Evil Twin monitor, and
Evil Twin AP adapters. Choices are written to `capture.interface` and
`evil_twin.*`, and the monitor role is kept in sync, so the USB adapter you
picked stays the default instead of the built-in radio being auto-selected.

`providers check` tests Ollama, OpenAI, Anthropic Claude, DeepSeek, and Custom
in parallel and shows missing keys or unreachable endpoints inline.

The shell runs on the host only: it needs a real TTY and the host interface
list. In scripts, systemd, or CI use `netaresenal run` instead.

## Evil Twin (authorized testing only)

The `evil_twin` module is an **active** test for networks you own or are
explicitly authorized to assess. It drives proven external tools instead of
reimplementing 802.11, DHCP, or hostapd in Python:

| Role | Tool |
|---|---|
| Rogue access point | `hostapd` (WPA-Personal) or `hostapd-mana` (WPA-Enterprise, `mana_wpe=1`, `mana_credout`) |
| DHCP and DNS hijack | `dnsmasq` |
| Deauthentication | `aireplay-ng` on a monitor-mode adapter |
| Captive portal | Python standard-library HTTP server |
| Redirect | `iptables` NAT PREROUTING rule |
| Optional PMKID | `hcxdumptool` |

The orchestrator is a real event-driven state machine, not a sleep script:

```text
IDLE -> RECON -> AP_UP -> DEAUTH_LOOP -> CLIENT_ASSOC
     -> PORTAL_ACTIVE -> CRED_CAPTURED -> TEARDOWN
```

`ERROR` is reachable from every live state. Transitions come from hostapd log
lines (`AP-ENABLED`, `AP-STA-CONNECTED`), `iw` interface checks, dnsmasq
`DHCPACK`, the first portal HTTP request, iptables rule state, portal POSTs,
process exits, and hard deadlines.
Hostapd, dnsmasq, aireplay-ng, and hcxdumptool logs are shown live in xterm
windows when a display is available; set `open_xterm: false` or pass
`--no-xterm` to keep them in the session log files.

**Requirements and guardrails**

1. Two adapters: one in monitor mode for recon/deauth, one managed adapter for
   the rogue AP. The guided `setup` prompts for both roles and saves them;
   `capture.interface` (or `wifi setup interface <name>`) is used as the monitor
   adapter when `evil_twin.monitor_interface` is blank, so a selected USB radio
   is not silently replaced by the built-in adapter. Missing roles are still
   detected automatically; startup fails fast if the adapters are missing,
   identical, or in the wrong mode. Hardware probing also rejects two
   interfaces that share one radio/`phy`.
2. Tools on `PATH` (or set absolute binary paths in config): `hostapd` or
   `hostapd-mana`, `dnsmasq`, `aireplay-ng`, `iptables`, `iw`, and `ip`.
   `hcxdumptool` is optional unless `strategy: pmkid_first`;
   `hcxpcapngtool` is used when available to convert `pcapng` to `.22000`.
3. Target BSSID/SSID/channel are configuration or CLI options. In the shell,
   the selected scan target is used automatically; with no selection it picks
   the strongest AP, and with no scan results it scans first. The target SSID,
   BSSID, channel, and portal page name all come from that AP. With no BSSID,
   the rogue AP still runs but deauth is skipped.
4. Optional `allowlist.bssids` / `allowlist.ssids` warns when the selected
   target is outside the engagement scope. It is a warning, not a substitute
   for real authorization.

Start with a dry run. By default it is **offline**: it validates the config,
interface names, tool lookups, and target without running `iw`, `sudo`, a scan,
or any attack tool. Add `--probe` (or `--preflight`) to also check adapter
modes, radio capabilities, and privileges:

```bash
# Merge config/evil_twin.example.yaml into config/config.yaml, or edit the
# evil_twin: section already present in config/config.yaml.
netaresenal evil-twin --dry-run \
  --monitor-interface wlan1 --ap-interface wlan2 \
  --bssid AA:BB:CC:DD:EE:FF --ssid Authorized-Test --channel 6

# Same checks, plus iw/sudo hardware probes:
netaresenal evil-twin --dry-run --probe
```

Run the session from the CLI:

```bash
sudo netaresenal evil-twin
```

Or from the interactive shell:

```text
netaresenal > wifi
netaresenal/wifi > scan
netaresenal/wifi > target HomeWifi
netaresenal/wifi > eviltwins dry-run
netaresenal/wifi > eviltwins start
netaresenal/wifi > eviltwins status
```

Strategies:

- `both` (default) tries PMKID capture first, then runs the Evil Twin, portal,
  and deauth flow.
- `pmkid_first` stops after a successful PMKID capture and falls back to the
  Evil Twin flow when no PMKID is observed.
- `evil_twin_only` skips `hcxdumptool` entirely.

Cleanup is unconditional: normal exit, exceptions, Ctrl+C, and SIGTERM stop
every owned process group, remove the redirect rule, delete the temporary AP
address, close the portal, and remove temporary hostapd/dnsmasq configs. The
redirect rule carries a unique `netaresenal-...` comment; a small
`active_session.json` marker lets the next run remove a rule and AP address
left behind by a killed session. Session directories are mode `0700`, and
credential/result files are `0600`.

Session logs stay under `captures/evil_twin/session_*` and records are appended
to `data/evil_twin.jsonl` (both configurable). Credentials are redacted at INFO
and in the JSONL sink by default. Full plaintext capture requires the explicit
`log_credentials: true` setting or `--log-credentials` flag and is logged only
at DEBUG. `hostapd-mana` enterprise credentials are parsed into the same
structured records instead of being recorded as a path only.

Portal readiness advances on a dnsmasq `DHCPACK` **or** the first HTTP request
from a client, so static-IP clients still reach `PORTAL_ACTIVE`. The portal
answers Android/iOS/macOS/Windows captive-portal probes with a redirect to the
form. If `aireplay-ng` exits with an error, the session fails visibly with the
tail of its log instead of silently continuing. PMKID success is matched to the
target BSSID, and a `.22000` hash file is produced when `hcxpcapngtool` is
available.

The monitoring pipeline persists each detected event immediately and moves LLM
analysis and alert delivery to a bounded worker queue, so a slow provider cannot
stall packet capture. Queue-full drops are counted and logged.

> The Evil Twin module is not passive. Use it only on networks you own or are
> explicitly authorized to test, and keep the engagement scope in the
> `allowlist`.

---

## CLI reference

| Command | Purpose |
|---|---|
| `netaresenal setup` | Open the shell and run the guided first-run setup. `--force` skips the existing-config notice. |
| `netaresenal shell` | Interactive shell: configuration, monitor control, events, Wi-Fi tools, and validation. |
| `netaresenal tui` | Hidden compatibility alias for `netaresenal shell`. |
| `netaresenal config` | Open the shell, or use `--show`/`--json` to print the redacted config and `--theme NAME` to save a theme. |
| `netaresenal run` | Headless capture/detect/analyze/alert loop (systemd, scripts). |
| `netaresenal validate` | Validate config, rules, tshark/Scapy, capture permissions, interface, storage, channels, LLM. `--offline` skips the provider call. |
| `netaresenal doctor` | Check host tools (`tshark`, `dumpcap`, `iw`, `airmon-ng`, `notify-send`) and capture permissions. `--json` for scripts. |
| `netaresenal test-alert` | Send a synthetic alert through every configured channel. `--severity` selects the test severity. |
| `netaresenal replay <file>` | Run detectors against a pcap/pcapng/JSON/JSONL file. `--mock-llm`, `--no-llm`, `--json`. |
| `netaresenal agent [question]` | Read-only defensive agent over stored events. `--incidents`, `--report`, `--status`, `--minutes`, `--json`. |
| `netaresenal dashboard` | Live `rich` view of recent alerts from SQLite. `--db`, `--refresh`. |
| `netaresenal interfaces` | List physical and USB-backed interfaces with addresses and adapter names. `--all` includes loopback/bridge/virtual interfaces. |
| `netaresenal monitor-mode <iface>` | Enter monitor mode on a wireless interface (`--off` to revert, `--status` to report). Rebinds RTL8188EUS adapters to the `8188eu` driver first. Needs root. |
| `netaresenal evil-twin` | Evil Twin orchestration from a monitor adapter plus a second AP adapter. `--dry-run` (offline), `--probe`, `--strategy`, `--no-xterm`, `--json`. |
| `netaresenal providers` | List every LLM provider. `--check` tests all configured API keys and endpoints; `--json`, `--strict`. |
| `netaresenal version` | Print the version. |

Common options: `--config PATH`, `--env-file PATH`.

Useful examples:

```bash
netaresenal shell
netaresenal doctor
netaresenal interfaces
netaresenal evil-twin --dry-run
netaresenal providers --check
netaresenal replay tests/fixtures/sample_packets.json --mock-llm
netaresenal replay capture.pcap --no-llm --json > events.json
netaresenal run --interface eth0 --no-alerts
netaresenal validate --offline
netaresenal test-alert --severity critical
```

---

## Shell commands

The module directories above are the primary interface. Every command is also
available by its flat name from the main menu, so scripts and older habits keep
working. Run `help` inside the shell for the live list; this is the reference.

| Command | Usage | Notes |
|---|---|---|
| `help` | `help [command]` | Usage and subcommands for one command. |
| `version` | `version` | Installed version. |
| `set` | `set <key> <value>` | Change one dotted setting in memory. Quote values with spaces. |
| `get` | `get <key>` | Print one setting. |
| `show` | `show [section]` | Redacted config: `capture`, `detection`, `llm`, `alerts`, `storage`, `ui`, `secrets`, or `all`. |
| `save` | `save` | Write `config.yaml` and `.env` (secrets file is `0600`). |
| `reload` | `reload` | Re-read both files and discard in-memory changes. |
| `modules` | `modules [on\|off] <name>` | Bare `modules` lists detector state. |
| `channels` | `channels [on\|off] <name>` | Bare `channels` lists alert-channel state. |
| `status` | `status` | Run state, provider/model, interface, counts, and missing secrets. |
| `run` (`start`) | `run` | Start the monitor child process. |
| `stop` | `stop` | Stop the monitor. |
| `restart` | `restart` | Stop and start the monitor. |
| `events` | `events [n]` | Recent SQLite alerts and LLM review findings (default 20). |
| `traffic` | `traffic [seconds]` | Short capture + throughput/talker/beacon analytics (default 5s). |
| `packets` | `packets [seconds]` | Short live packet feed (default 10s). |
| `interfaces` | `interfaces` | Physical/USB interfaces with addresses, mode, and default flag. |
| `providers` | `providers [check]` | Provider table; `check` tests every key and endpoint. |
| `wifi` | `wifi status\|setup [interface\|driver ...\|monitor on\|off]\|install\|scan [s]\|list\|target <bssid\|ssid\|n>\|kick [n]\|handshake [s]\|wpscrack [wordlist]\|eviltwins [status\|dry-run\|start]\|pcap [s]\|channel <n>\|restore` | Adapter selection/setup, AP scans, deauth, handshake capture/cracking, authorized Evil Twin, and pcaps. |
| `validate` | `validate` | Offline config/rule/capture validation. |
| `doctor` | `doctor` | Host tool and capture-permission check. |
| `alert` | `alert test [low\|medium\|high\|critical]` | Send a synthetic alert through configured channels. |
| `replay` | `replay <file>` | Run detectors against a pcap/JSON/JSONL file. |
| `ticker` | `ticker on\|off` | Stream new findings as they arrive. |
| `setup` | `setup` | Guided provider/interface setup. |
| `clear` | `clear` | Clear the screen and scrollback, leaving only the prompt. |
| `quit` (`exit`) | `quit` | Leave the shell. |

Supported `set` keys include `capture.interface`, `capture.bpf`,
`capture.window`, `capture.buffer`, `detection.cooldown`,
`detection.thresholds.*`, `llm.provider`, `llm.model`, `llm.base_url`,
`llm.api_key`, `llm.enabled`, `llm.min_severity`, `llm.timeout`,
`alerts.min_severity`, `alerts.channels`, `storage.db`, `storage.jsonl`,
`ui.theme`, and `evil_twin.*` core settings. `Tab` completes these keys and
their values where possible.

Available themes: `default` (cyan accents), `dark`, `light`, `mono`, and
`cyber`. The choice is stored in `config.yaml` under `ui.theme` and applies to
validation output, replay tables, and the dashboard.

Non-interactive equivalents:

```bash
netaresenal config --show              # redacted YAML
netaresenal config --show --json       # machine-readable JSON
netaresenal config --theme cyber       # set and save a theme
```

If the venv is not activated, use the path-qualified binary:

```bash
.venv/bin/netaresenal config --show
.venv/bin/netaresenal config --show --json
```

---

## Configuration

Configuration is split deliberately:

- **`.env`** — secrets and provider selection only. Never commit it.
- **`config/config.yaml`** — runtime behavior, safe to commit.
- **`config/detection_rules.json`** — detector rules, parameters, and severity hints.

Environment variables take precedence over `.env` values. `config.yaml` is
validated with Pydantic; unknown keys are rejected to catch typos.

Path overrides are available for packaged deployments:

| Variable | Meaning |
|---|---|
| `NETARESENAL_HOME` | Project root containing `config/` and `data/`. |
| `NETARESENAL_CONFIG` | Explicit path to `config.yaml`. |
| `NETARESENAL_ENV_FILE` | Explicit path to `.env`. |
| `NETARESENAL_RULES` | Explicit path to `detection_rules.json`. |
| `NETARESENAL_LOG_LEVEL` | Default log level when `--log-level` is not passed. |

### `.env`

Provider wire formats:

- **Ollama** — `/api/chat` with `format: "json"`.
- **OpenAI / DeepSeek / Custom** — `/chat/completions`, with a text-mode retry
  when a server rejects `response_format`.
- **Anthropic Claude** — `/v1/messages` with the `x-api-key` and
  `anthropic-version` headers.

| Key | Default | Notes |
|---|---|---|
| `LLM_PROVIDER` | `ollama` | `ollama`, `openai`, `deepseek`, `anthropic`, or `custom`. |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama server root. |
| `OLLAMA_MODEL` | `mistral` | Any model pulled into Ollama. |
| `OPENAI_API_KEY` | empty | Required for `openai`. |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | Works with vLLM, LM Studio, OpenRouter, etc. |
| `OPENAI_MODEL` | `gpt-4o-mini` | Provider-specific model id. |
| `DEEPSEEK_API_KEY` | empty | Required for `deepseek`. |
| `DEEPSEEK_BASE_URL` | `https://api.deepseek.com/v1` | DeepSeek OpenAI-compatible root. |
| `DEEPSEEK_MODEL` | `deepseek-chat` | DeepSeek model id. |
| `ANTHROPIC_API_KEY` | empty | Required for `anthropic` (Claude). |
| `ANTHROPIC_BASE_URL` | `https://api.anthropic.com/v1` | Anthropic Messages API root. |
| `ANTHROPIC_MODEL` | `claude-3-5-sonnet-latest` | Claude model id. |
| `CUSTOM_API_KEY` | empty | Optional for local `custom` endpoints. |
| `CUSTOM_BASE_URL` | `http://localhost:8000/v1` | Any OpenAI-compatible endpoint. |
| `CUSTOM_MODEL` | `local-model` | Model served by the custom endpoint. |
| `TELEGRAM_BOT_TOKEN` | empty | From `@BotFather`. |
| `TELEGRAM_CHAT_ID` | empty | Target chat/channel id. |
| `DISCORD_WEBHOOK_URL` | empty | Server settings → Integrations → Webhooks. |

### `config/config.yaml`

| Section | Key | Default | Meaning |
|---|---|---|---|
| `capture` | `interface` | `eth0` | Interface to sniff. |
| `capture` | `bpf_filter` | `ip or arp` | BPF filter passed to tshark/Scapy. Empty disables it. |
| `capture` | `window_seconds` | `10` | Analysis window length. |
| `capture` | `buffer_size` | `5000` | Max packets per window; processed early when full. |
| `detection` | `enabled` | all seven | Detector names to run. |
| `detection` | `cooldown_seconds` | `60` | Suppress repeat alerts for the same detector/src/dst. |
| `detection.thresholds` | `port_scan_unique_ports` | `20` | Distinct destination ports to flag. |
| | `port_scan_window_seconds` | `5` | Sliding window for the port count. |
| | `dns_tunnel_entropy_threshold` | `4.0` | Bits/char for a suspicious label. |
| | `dns_tunnel_min_queries` | `10` | High-entropy queries needed to fire. |
| | `dns_tunnel_min_label_length` | `20` | Minimum leftmost label length. |
| | `arp_spoof_window_seconds` | `10` | Informational window for ARP events. |
| | `arp_spoof_max_tracked_ips` | `10000` | Bound on cross-window ARP history. |
| | `traffic_spike_bytes_per_sec` | `10000000` | Absolute rate floor. |
| | `traffic_spike_multiplier` | `2.0` | Required multiple of the rolling baseline. |
| | `traffic_spike_min_bytes` | `100000` | Ignore tiny windows. |
| | `traffic_spike_baseline_windows` | `5` | Baseline history depth. |
| | `wifi_deauth_min_frames` | `5` | Deauth/disassoc frames needed in a burst. |
| | `wifi_deauth_window_seconds` | `10` | Burst window for deauth detection. |
| | `router_admin_ip` | empty | Router IP; empty auto-detects the default gateway. |
| | `router_admin_ports` | `22,23,80,443,...` | Admin/login ports on the router. |
| | `router_admin_min_attempts` | `1` | Attempts needed before a critical event. |
| | `beaconing_min_beacons` | `6` | Contacts needed before a flow is flagged as beaconing. |
| | `beaconing_max_interval_seconds` | `120` | Largest accepted mean beacon interval. |
| | `beaconing_max_jitter` | `0.35` | Max relative jitter (`stdev/mean`) for a regular cadence. |
| `llm` | `enabled` | `true` | Toggle LLM enrichment. |
| `llm` | `min_severity_to_analyze` | `low` | Events below this skip the LLM. |
| `llm` | `timeout_seconds` | `30` | Provider request timeout. |
| `alerts` | `enabled` | `[telegram, discord]` | Any of `telegram`, `discord`, `desktop`. |
| `alerts` | `min_severity` | `medium` | Minimum final severity to dispatch. |
| `storage` | `db_path` | `data/netaresenal.db` | SQLite path. |
| `storage` | `jsonl_path` | `data/events.jsonl` | Raw event JSONL path. |
| `ui` | `theme` | `default` | Terminal theme: `default`, `dark`, `light`, `mono`, or `cyber`. |
| `evil_twin` | `authorized` | `false` | Deprecated and ignored; kept so older config files still load. |
| `evil_twin` | `monitor_interface` / `ap_interface` | empty | Two different adapters: monitor for deauth, managed for the rogue AP. The guided setup saves both; when the monitor role is empty, `capture.interface` is used before host autodetection. |
| `evil_twin` | `target` | empty | Target `bssid`, `ssid`, and `channel`. In the shell the selected scan result is used automatically. |
| `evil_twin` | `allowlist` | empty | BSSID/SSID scope warning list. |
| `evil_twin` | `strategy` | `both` | `pmkid_first`, `evil_twin_only`, or `both`. |
| `evil_twin` | `portal` | `10.0.0.1/24` | Portal IP/port, DHCP range, lease time, and server name. |
| `evil_twin` | `hostapd` | personal | Binary/security mode, SSID, channel, country, decoy passphrase, mana options. |
| `evil_twin` | `deauth` | continuous | Count, interval, and optional target client. |
| `evil_twin` | `timeouts` | 20-300s | Hard deadlines for AP, association, portal, and credential waits. |
| `evil_twin` | `log_credentials` | `false` | Explicit opt-in for plaintext credentials (DEBUG/sink). |
| `evil_twin` | `output_dir` / `result_path` | `captures/evil_twin`, `data/evil_twin.jsonl` | Session logs and result sink. |

### `config/detection_rules.json`

Each rule maps a detector to parameters and a severity hint. Rule parameters
override the corresponding values in `config.yaml`.

```json
{
  "name": "port-scan-burst",
  "detector": "port_scan",
  "params": {
    "port_scan_unique_ports": 20,
    "port_scan_window_seconds": 5
  },
  "severity": "high",
  "enabled": true
}
```

The file may be a top-level array or an object with a `rules` array. Rule names
must be unique. `severity` becomes the event's `severity_hint`; the LLM may
escalate it, but the final severity is always at least the detector hint.

---

## Detection logic

### `port_scan`

Groups TCP/UDP packets by source IP and slides a `port_scan_window_seconds`
window over them. If one source contacts at least
`port_scan_unique_ports` distinct destination ports in that window, one event
is emitted with the sampled ports, packet count, and destination.

### `dns_tunnel`

Groups DNS queries by source IP. For each query, takes the leftmost label,
computes Shannon entropy, and counts queries whose label is at least
`dns_tunnel_min_label_length` characters and whose entropy is at least
`dns_tunnel_entropy_threshold`. Fires when at least
`dns_tunnel_min_queries` such queries appear in the window.

### `arp_spoof`

Examines ARP packets and tracks `IP -> MAC` bindings. An event fires when:

- the same IP is advertised by two different MACs in the window, or
- a previously seen IP changes MAC across windows (bounded history).

This can also catch legitimate HA/failover MAC changes; correlate before
blocking.

### `traffic_spike`

Sums bytes per source IP over the window and computes bytes/second. Fires when
the rate is at least `traffic_spike_bytes_per_sec` **and** at least
`traffic_spike_multiplier` times the source's rolling baseline (once a baseline
exists). A minimum byte count avoids firing on tiny windows.

### `wifi_deauth`

Detects 802.11 deauthentication and disassociation floods. Fires when one
transmitter sends at least `wifi_deauth_min_frames` frames toward the same BSSID
inside `wifi_deauth_window_seconds`.

This detector requires a monitor-mode interface and a BPF filter that admits
802.11 management frames. A normal managed Wi-Fi interface cannot see deauth
frames from other clients, and the default `ip or arp` filter excludes them.

On Linux:

```bash
sudo airmon-ng start wlx306893553503
# use the resulting monitor interface, e.g. wlx306893553503mon
netaresenal config    # select it and clear the BPF filter
make run
```

Monitor mode usually disconnects the adapter from its normal network, so use a
dedicated adapter or expect the host to lose Wi-Fi while capturing.

### `router_admin`

Critical detector for access or login attempts against the router admin
interface. It auto-detects the gateway for the selected capture interface, so
`192.168.1.1`, `192.168.0.1`, `10.0.0.1`, or any other router address works
without editing the config.

It watches traffic from clients to the gateway on admin ports:

- HTTP/HTTPS web UI
- SSH and Telnet
- common alternate admin ports such as 8000, 8008, 8080, 8443, 8888, 5000,
  and 10443

Login-ish paths such as `/login`, `/admin`, `/cgi-bin`, `/goform`, and `/setup`
are included in the event details. These alerts are **critical** and appear in
the Threats tab immediately (subject to the normal cooldown). Set
`router_admin_ip` manually if the router is not the default gateway.

### `beaconing`

Detects hosts that contact an external destination on a fixed schedule — a
classic command-and-control (C2) or periodic-exfiltration signal. It groups
traffic by `(source, destination, port, protocol)`, accumulates timestamps
across windows, and fires when the intervals are regular enough:

- at least `beaconing_min_beacons` contacts (default 6)
- mean interval within `beaconing_max_interval_seconds` (default 120)
- relative jitter (`stdev / mean`) at or below `beaconing_max_jitter`
  (default 0.35)

Internal destinations are ignored, so normal LAN polling does not fire. These
alerts are **medium** severity.

Each detector returns `Event` objects:

```json
{
  "id": "…",
  "timestamp": "2026-01-01T00:00:00Z",
  "detector": "port_scan",
  "src_ip": "10.0.0.66",
  "dst_ip": "10.0.0.10",
  "severity_hint": "high",
  "raw_features": {"unique_ports": 25}
}
```

---

## LLM output contract

The provider must return strict JSON. netaresenal validates it with Pydantic,
strips optional markdown fences, and downgrades unparseable responses to
`other`/`low` with confidence `0.0`:

```json
{
  "severity": "low|medium|high|critical",
  "category": "port_scan|dns_tunnel|arp_spoof|traffic_spike|wifi_deauth|router_admin|beaconing|other",
  "summary": "one-sentence plain-English description",
  "evidence": ["bullet 1", "bullet 2"],
  "recommended_action": "what the operator should do",
  "confidence": 0.0
}
```

The system prompt explicitly treats event fields as untrusted data to reduce
prompt-injection risk from attacker-controlled DNS names, HTTP fields, and
similar strings.

---

## Pipeline flow

1. Load `.env` → `config.yaml` → `detection_rules.json`; fail fast on invalid
   configuration.
2. If no usable `.env`, fail with instructions to run `netaresenal setup`
   (the interactive shell is the only place setup runs).
3. Start tshark (or Scapy) and stream parsed `Packet` objects.
4. Accumulate a rolling window (`capture.window_seconds` or `buffer_size`).
5. Run enabled detectors → `Event` list.
6. For events at or above `llm.min_severity_to_analyze`, call the LLM and
   validate its JSON. On failure, use the heuristic fallback.
7. Merge detector hint + analysis; final severity is the maximum.
8. Persist the event and alert to SQLite and JSONL.
9. If final severity ≥ `alerts.min_severity`, dispatch to enabled channels.
10. On `SIGINT`/`SIGTERM`, stop capture, flush the final window, and close
    storage/channels.

---

## Replay fixtures

`tests/fixtures/sample_packets.json` contains 61 synthetic packets that trigger
the four IP-level detectors:

```bash
netaresenal replay tests/fixtures/sample_packets.json --mock-llm
```

Expected summary:

- 61 packets, 1 analysis window
- 4 events: `port_scan`, `dns_tunnel`, `arp_spoof`, `traffic_spike`
- analysis mode `mock` (or `ollama (live)` after setup with a reachable model)

Replay accepts:

- `.json` array or JSONL of packet objects
- `.pcap` / `.pcapng` via tshark (Scapy fallback)

Replay never writes to SQLite/JSONL, so it is safe for CI and demos.

---

## Adding a detector

1. Create `src/netaresenal/detectors/my_detector.py`:

   ```python
   from collections.abc import Sequence
   from ..capture.packet_parser import Packet
   from .base import Detector, Event

   class MyDetector(Detector):
       name = "my_detector"

       def analyze(self, window: Sequence[Packet]) -> list[Event]:
           packets = self._packets(window)
           # ... deterministic logic ...
           return []
   ```

2. Add the name to `KNOWN_DETECTORS` in `src/netaresenal/config/models.py`.
3. Register the class in `DETECTOR_CLASSES` in
   `src/netaresenal/detectors/registry.py`.
4. Add default thresholds to `DetectionThresholds` (or use `params` in rules).
5. Add a rule to `config/detection_rules.json` and include the detector in
   `config/config.yaml` → `detection.enabled`.
6. Add fixture packets and tests in `tests/test_detectors.py`.
7. Update this README's detection table.

Detectors receive a window snapshot and may keep only small, bounded state
(for baselines). Do not perform I/O, call the LLM, or mutate global state inside
`analyze`.

---

## Testing

```bash
make test        # pytest
make cov         # pytest --cov
make lint        # ruff
make typecheck   # mypy
```

The suite:

- Exercises every detector against positive and negative fixtures.
- Mocks every provider with `httpx.MockTransport`; no network calls.
- Validates config precedence, secret handling, and atomic writers.
- Covers SQLite/JSONL persistence, alert rendering, and the monitor pipeline.
- Runs the full replay pipeline against the bundled fixture with the mock LLM.
- Exercises tshark EK and flat-fixture packet normalization.
- Exercises shell configuration helpers (`set`/`get`/toggles/save/reload) and
  command dispatch, including invalid keys and unknown commands.
- Renders every built-in theme to confirm all themed markup resolves.
- Covers Ollama, OpenAI, Anthropic Claude, DeepSeek, and custom
  OpenAI-compatible provider wiring with mocked HTTP transports.
- Parses fake USB sysfs data to verify adapter-name detection and physical
  interface filtering.
- Verifies packet-batch prompt construction and suspicion thresholds.
- Checks all-provider diagnostics, including missing keys and healthy clients.
- Scores aggregated flows and verifies port scans, network sweeps, brute force,
  RST floods, DNS TXT bursts, ARP conflicts, deauth floods, outbound transfers,
  and clean-traffic pre-filter behavior.
- Stores Review true-positive/false-positive labels in SQLite.
- Tests rolling traffic analytics: top talkers, protocol mix, external
  destinations, beaconing candidates, and upload/download asymmetry.
- Tests router-admin login detection, critical severity, and automatic gateway
  discovery.

CI-safe environment variables are cleared per test; tests never read your real
`.env` or provider keys.

---

## Troubleshooting

**`tshark: command not found`**  
Run `sudo ./scripts/install_host_tools.sh`, or install `tshark` from your
package manager. Without it, the Scapy fallback is used automatically. Run
`make doctor` to see every missing host tool at once.

**`tshark` exits with a permissions error**  
Typical symptom: the monitor starts, stops after one second, and the log shows
`Couldn't run /usr/bin/dumpcap in child process: Permission denied`.

Run the capture-permission fix once:

```bash
make install-tools        # same as: sudo ./scripts/install_host_tools.sh
```

The script grants `dumpcap` the `cap_net_raw` and `cap_net_admin`
capabilities, adds your user to the `wireshark` group, and applies an ACL so it
works immediately without a logout. Verify with:

```bash
make doctor                      # tools + capture permission
netaresenal validate --offline   # capture should now be PASS
```

**Monitor mode or Wi-Fi scanning fails**
Those are separate host steps. Install `iw`/`aircrack-ng` with
`make install-tools`, then run `sudo netaresenal monitor-mode wlan0`.

**No packets on the chosen interface**  
Check `ip addr` and `ip route`. Use `tshark -D` to list interfaces.

**`netaresenal run` exits with "no usable LLM configuration"**
`run` never prompts. Run `netaresenal setup` in a real terminal (or edit `.env`
+ `config/config.yaml` directly), then start it again. `make doctor` verifies
the host side.

**Ollama connection refused**  
Start `ollama serve`, pull the model (`ollama pull mistral`), and verify
`curl http://localhost:11434/api/tags`. Keep the default base URL for a local
Ollama install.

**LLM analysis falls back to heuristic**  
Check `netaresenal validate` (without `--offline`). Provider errors are logged
and downgraded without stopping capture.

**The shell will not start the monitor**

`run` refuses until provider credentials and enabled alert channels are
configured. Use `setup` or `set`, then `status` to see exactly what is missing.
`netaresenal validate` shows the same checks.

**The shell is garbled or has no colors**

Use a modern terminal with 256-color support and run `netaresenal shell` from a
real TTY (not a pipe). `make run-headless` is the non-interactive path.

**DeepSeek, Claude, or a custom endpoint returns 401/404**  
Check the provider's `*_BASE_URL` and model id. Claude uses
`https://api.anthropic.com/v1`; DeepSeek uses `https://api.deepseek.com/v1`.
Custom endpoints must expose an OpenAI-compatible `/chat/completions` path.

**No alerts arrive**  
Run `netaresenal test-alert`. Confirm the channel is listed in
`alerts.enabled`, credentials are present, and the final severity meets
`alerts.min_severity`. Desktop notifications need `notify-send` (Linux),
`osascript` (macOS), or PowerShell (Windows).

**Too many/too few alerts**  
Tune `detection.thresholds` and `detection.cooldown_seconds`. Rule `params`
override config thresholds, so check both files.

---

## Security and privacy

- netaresenal is **passive by default**: it does not inject, block, or modify traffic. The optional `evil_twin` module is an explicit, authorization-gated active test and does inject deauth frames and AP/DHCP/firewall configuration.
- Only packet metadata and derived features are stored. Payload bytes are not
  persisted. Event features may include DNS names and IP addresses.
- Secrets live in `.env` (mode `0600`) and are excluded from YAML serialization,
  logs, and exception messages. Telegram bot tokens and Discord webhook URLs are
  never logged.
- LLM prompts contain event metadata, not raw packet payloads. Choose Ollama for
  sensitive networks so data stays local.
- netaresenal runs natively with only the capture capabilities it needs.
  Prefer `dumpcap` `cap_net_raw`/`cap_net_admin` (or the `wireshark` group) over
  running the agent as root; the bundled systemd unit grants only those two
  capabilities.
- Prompt-injection defenses are best-effort. Treat LLM output as advisory and
  verify recommended actions before blocking or isolating hosts.

Read [SECURITY.md](SECURITY.md) for reporting and hardening guidance.

---

## Project layout

```text
.
├── README.md
├── LICENSE
├── SECURITY.md
├── .env.example
├── .gitignore
├── pyproject.toml
├── requirements.txt
├── install.sh
├── Makefile
├── config/
│   ├── config.yaml
│   ├── detection_rules.json
│   └── logging.yaml
├── src/netaresenal/
│   ├── main.py
│   ├── cli.py
│   ├── replay.py
│   ├── errors.py
│   ├── config/{loader,models,display}.py
│   ├── capture/{tshark_runner,packet_parser,interfaces,network,wifi_toolkit}.py
│   ├── evil_twin/{state,process,configs,portal,pmkid,orchestrator,models}.py
│   ├── analysis/{flows,traffic,review}.py
│   ├── agent/{models,profiles,registry,scope,policy,audit,incidents,prompts,model,runtime}.py
│   ├── agent/tools/{base,read}.py
│   ├── detectors/{base,port_scan,dns_tunnel,arp_spoof,traffic_spike,wifi_deauth,router_admin,beaconing,registry}.py
│   ├── llm/{base,ollama_client,openai_client,anthropic_client,prompts,providers}.py
│   ├── alerts/{base,telegram,discord,desktop}.py
│   ├── storage/{db,events,evil_twin}.py
│   ├── shell/{commands,completer,context,shell}.py
│   ├── ui/{dashboard,theme}.py
│   └── utils/logger.py
├── tests/
│   ├── fixtures/sample_packets.json
│   ├── conftest.py
│   ├── test_config_loader.py
│   ├── test_agent_{config,policy,profiles,scope,audit,incidents,tools,runtime}.py
│   ├── test_detectors.py
│   ├── test_interfaces.py
│   ├── test_llm_clients.py
│   ├── test_monitor.py
│   ├── test_packet_parser.py
│   ├── test_packet_review.py
│   ├── test_replay.py
│   ├── test_shell.py
│   ├── test_storage_and_alerts.py
│   ├── test_theme.py
│   └── test_traffic.py
└── scripts/
    ├── install_host_tools.sh
    ├── install_tshark.sh   # compatibility wrapper
    └── netaresenal.service # systemd unit template
```

---

## License

MIT. See [LICENSE](LICENSE).
