# Security Policy

## Scope and authorized use

netaresenal is a defensive network monitoring tool. It is intended only for
networks you own or are explicitly authorized to administer. Capturing traffic
on third-party networks, intercepting communications without consent, or using
the tool to facilitate attacks is prohibited and may be illegal.

The maintainers do not accept responsibility for misuse. You are responsible
for complying with applicable laws, privacy rules, and organizational policy.

## Reporting a vulnerability

Please do not open a public issue for security-sensitive reports.

- Use the repository's private security advisory feature, or
- Email the maintainers with a description, reproduction steps, affected
  version, and any suggested fix.

We aim to acknowledge reports within 7 days and to publish a coordinated fix
before public disclosure.

## Threat model

netaresenal is designed for a trusted operator on a trusted host:

- It runs with packet-capture privileges (`CAP_NET_RAW`, `CAP_NET_ADMIN`).
- It reads secrets from `.env` and environment variables.
- It sends event metadata to a configured LLM provider.
- It sends alerts to Telegram, Discord, or a desktop notification backend.

It is **not** hardened against a local attacker who can already read the
operator's files or modify the configuration. It does not provide traffic
blocking, inline prevention, or tamper-evident audit logging.

## Hardening recommendations

1. **Run with least privilege.** Prefer `dumpcap` capabilities or membership in
   the `wireshark` group over running the agent as root.
2. **Protect secrets.** Keep `.env` mode `0600`, never commit it, and rotate
   bot tokens/webhook URLs if they leak.
3. **Use local inference for sensitive traffic.** Ollama keeps event metadata
   on the host. Remote providers receive event metadata and derived features.
4. **Restrict network egress.** The monitor only needs outbound HTTPS to the
   configured LLM/alerts endpoints (or localhost for Ollama).
5. **Review LLM output.** The model is advisory. Verify evidence and
   recommended actions before blocking or isolating a host.
6. **Keep dependencies patched.** Run `pip install -U` in a controlled window
   and re-run `./install.sh` after pulling changes.
7. **Protect the data directory.** SQLite and JSONL contain IP addresses, DNS
   names, and detection features. Apply filesystem permissions and retention
   policies appropriate to your environment.
8. **Do not expose the dashboard or database remotely.** It has no
   authentication layer.

## Prompt injection

Event fields (DNS names, HTTP metadata, interface info) are attacker-influenced.
The LLM prompt delimits event data and instructs the model to treat it as
untrusted. This reduces but does not eliminate prompt-injection risk. Never let
LLM output directly drive destructive automation.

## Privilege notes

netaresenal runs natively on the host. Prefer giving `dumpcap` the
`cap_net_raw`/`cap_net_admin` capabilities (or the `wireshark` group) over
running the whole agent as root. `scripts/install_host_tools.sh` sets this up
and `netaresenal doctor` verifies it. The optional systemd unit grants only
`CAP_NET_RAW`/`CAP_NET_ADMIN` to the analyzer process.

Monitor mode, driver rebinding, the Evil Twin module, and desktop notifications
need host kernel/wireless access and should be run by an operator who is
authorized to do so.
