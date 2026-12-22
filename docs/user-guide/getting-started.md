# Getting Started with oysterAV

## Prerequisites

- Python ≥ 3.12 and [uv](https://docs.astral.sh/uv/)
- Host GTK4 / libadwaita for the optional GUI

## Install oyst-cli

```bash
uv sync --extra all
# or: uv sync --extra dev
uv run oyst-cli doctor
```

## First run (recommended)

Run the guided setup wizard equivalent:

```bash
uv run oyst-cli setup run --confirm --json
uv run oyst-cli status assess --json
```

First bootstrap can take several minutes (network + signature updates). Soft-failed steps (schedule timer, linger) are non-fatal; fix later with `oyst-cli schedule apply`.

The setup wizard includes a **Firewall** page: choose UFW, firewalld, or keep the host as-is. Prefer one manager only (never UFW and firewalld together). Soft-swap with:

```bash
uv run oyst-cli firewall select ufw --confirm   # or firewalld|none
uv run oyst-cli firewall recommend --json
```

Managed rules are edited in the GUI **Shield** tab once UFW or firewalld is active.

Or step-by-step:

```bash
uv run oyst-cli maintenance bootstrap --skip-lynis
uv run oyst-cli scan ~/Downloads --profile quick --json
```

## After system updates

```bash
uv run oyst-cli maintenance post-update
```

## Pack runtime

Full mode (default) bundles tools privately:

```bash
uv run oyst-cli runtime bootstrap --json
```

Or manually:

```bash
uv run oyst-cli runtime install --all
uv run oyst-cli runtime update
```

Lite mode uses host packages only — see [packaging/lite/README.md](../../packaging/lite/README.md).

## Recommended desktop schedule

```bash
uv run oyst-cli config set schedule.profile quick
uv run oyst-cli config set schedule.backend inherit
uv run oyst-cli config set scan.backend auto
uv run oyst-cli config set schedule.frequency daily
uv run oyst-cli config set schedule.time 02:00
uv run oyst-cli schedule apply
uv run oyst-cli clamav clamd ensure
```

Keep signatures fresh with `oyst-cli updates apply` or `maintenance post-update`
(freshclam → fangfrisch → rkhunter propupd). Known malware is
quarantined by itself and you are told; [what happens to a threat](threats.md) has the details
and how to turn it off.

Scan tuning keys (`scan.max_filesize`, `fangfrisch.providers`, `clamav.ignore_sigs`,
…) are documented in [docs/cli/pack-commands.md](../cli/pack-commands.md#scan-tuning-configtoml).

## Pack tiers

| Tier | Packs |
|------|-------|
| Required | clamav, freshclam |
| Recommended | rkhunter, chkrootkit, lynis, clamonacc, firewall |
| Optional | maldet, unhide, fail2ban, fangfrisch |

Run `oyst-cli doctor` for distro-specific install commands. On-access prevention /
host ClamAV blocking: [clamonacc prevention guide](clamonacc-prevention.md)
([ADR-008](../adr/008-clamav-host-cocontrol.md)).

## Privileged helper

Polkit elevation needs a root-owned `oyst_core` install (distro package or system
prefix). A user-writable git checkout is refused unless you pass `--dev`:

```bash
sudo uv run oyst-cli install-privileged-helper --dev   # development only
# Prefer packaged: sudo oyst-cli install-privileged-helper
```

See [CLI reference — Helper](../cli/reference.md#helper).

## Shell completion

Requires `oyst-cli` on `PATH`, or use `uv run` / `.venv/bin` after a uv checkout:

```bash
# bash
eval "$(_OYST_CLI_COMPLETE=bash_source uv run oyst-cli)"

# zsh
eval "$(_OYST_CLI_COMPLETE=zsh_source uv run oyst-cli)"
```

## CLI reference

See [docs/cli/reference.md](../cli/reference.md) for the full command tree.

## GUI (remapping phase — ADR-007)

```bash
uv sync --extra gui --extra dev
uv run oysterav
```

The GUI uses `OystClient` only — it never calls security tools directly ([ADR-002](../adr/002-cli-first-gui-is-client.md)).
New GUI features follow the remapping waves in [ADR-007](../adr/007-gui-remapping-phase.md) (CLI/RPC first).
