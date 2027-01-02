# GUI → CLI Contract

Living document mapping every GTK user-facing feature to CLI-first equivalents
([ADR-007](../adr/007-gui-remapping-phase.md) remapping phase; [ADR-002](../adr/002-cli-first-gui-is-client.md): CLI remains source of truth).

## Parity rules

1. **Every RPC method the GUI calls** must have a CLI command (`tests/test_cli/test_rpc_parity.py`).
2. **Every GUI workflow** must be reproducible with documented `oyst-cli` commands (this file).
3. **CLI may exceed GUI** — pack subcommands, `status assess`, `setup run`, audit trail, etc. are CLI-first extras.
4. **GUI may compose multiple RPC calls** — CLI often provides a single orchestrated command that is simpler.

### Coverage vs parity

| Layer | Role |
|-------|------|
| Parity AST / `--help` | Contract: method exists and maps to CLI (not behavioral coverage) |
| [`oysterav/gui/rpc_actions.py`](../../oysterav/gui/rpc_actions.py) + `tests/test_core/test_rpc_actions.py` | ADR-007 wiring: cancel, services, quarantine add, host security, audit, news, history, updates |
| Core/CLI unit tests | Mutations, parsers, allowlists (mocked tools) |
| `fail_under` in `pyproject.toml` | Floor on `oyst_core` + `oyst_cli` line coverage only (`oysterav` excluded) |

## Application shell

| GUI feature | CLI equivalent |
|-------------|----------------|
| Auto-start RPC backend on launch | GUI spawns a detached `oyst-cli serve --idle-exit 900` process (never an in-GUI thread); or run `oyst-cli serve` / a systemd user unit yourself |
| Tab switcher (Dashboard / Scan / Shield / Quarantine / Settings) | No single command — use tab-specific commands below |
| Global status bar (operational messages) | stderr/stdout from CLI commands |
| Update alert (idle; yellow; above news) | **`oyst-cli updates check --json`** (`updates.check`) — oysterAV GitHub Release + pack packages |
| Security news ticker (idle status bar; below updates) | **`oyst-cli news list [--json] [--sources …] [--max-age-days …]`** / `oyst-cli news refresh` |
| Auto setup wizard on first launch | `oyst-cli setup check` (exit 1 = show wizard equivalent) |

---

## Dashboard tab

Posture-only: health cards, banner, and recent scans. Runtime bootstrap and pack doctor live under **Settings → Maintenance / Security packs**.

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| Health banner (missing packs, stale sigs, clamd down, active job) | `status.assess` | **`oyst-cli status assess --json`** (severity, recommended actions) |
| Banner → Open Settings | — | `oyst-cli doctor --json` then `oyst-cli packs install <name>` |
| Protection card (clamd) | `status`; tap when stopped → `clamav.clamd.ensure`; when running → Settings Real-time | `oyst-cli status --json`; **`oyst-cli clamav clamd ensure`** |
| Definitions card | `status` (`signature_age_hours`, `fangfrisch_providers`) | `oyst-cli status --json` |
| Real-time card (clamonacc) | `status` + `services.status` | `oyst-cli status --json`; `oyst-cli services status --json` |
| Last scan card | `status` + `history.list` | `oyst-cli status --json` + `oyst-cli history --json` |
| Quarantine count card | `quarantine.list` | `oyst-cli quarantine list --json` |
| Host shield card | `firewall.status` + `services.status` (fail2ban) → navigate **Shield** | `oyst-cli firewall status --json`; `oyst-cli services status --json` |
| Helper card (only if missing/stale policy) | `auth.status` | `oyst-cli helper-status --json` |
| Recent scans list | `history.list` | `oyst-cli history --json` |
| Recent scans → open report | navigate Reports + `history.get` | `oyst-cli history show <job_id> --json` |
| Refresh on tab visit | `status`, `status.assess`, `history.list`, `quarantine.list`, `services.status`, `firewall.status`, `auth.status` | Same commands |

**Dashboard one-liner (scripting):**

```bash
oyst-cli status assess --json
oyst-cli history --json
oyst-cli quarantine list --json
```

---

## Scan tab

Two-column layout (stacks vertically on narrow windows): **Scan** controls (left) and **Scan Progress** + **Scan Results** pack cards (right). In-flight scans can be cancelled via `job.cancel`; live pack progress via `job.status`.

### Scan controls

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| **Run scan** | `job.start` (quarantine follows Settings `quarantine.auto`) | `oyst-cli scan [paths] --profile <p> [--quarantine --confirm] [--json]` |
| Browse folder / Browse file / Clear path | — | Path arguments to `oyst-cli scan` |
| Selected path label | — | — |
| Profile: Quick / Full / Suite / Integrity / Custom | — (passed to scan) | `oyst-cli scan --profile quick\|full\|suite\|integrity\|custom` |
| Custom pack checkboxes (clamav → unhide by typical duration) | `job.start` `packs` | `oyst-cli scan --profile custom --packs clamav,rkhunter,lynis …` |
| Cancel in-flight scan | `job.cancel` | `oyst-cli job cancel` |
| Clear stuck job lock | — (CLI only) | `oyst-cli job clear`; `oyst-cli job cancel --force` |
| Target: Home / Downloads / Desktop / Custom (hidden for Integrity) | — | `oyst-cli scan ~/Downloads` or explicit paths |

Integrity runs system-wide packs (`rkhunter`, `chkrootkit`, `unhide`); path controls are hidden. Custom profile exposes a pack picker on this tab.

### Scan Progress / Results

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| Live pack progress (poll while scanning) | `job.status` | `oyst-cli job status --json` |
| Per-pack result cards (longest → quickest: clamav…unhide) | — (from `job.start` result) | `--json` on scan output |
| Pack detail dialog (grouped findings + quarantine/propupd/resolve/copy) | `quarantine.add` / `rkhunter.propupd` / `rkhunter.resolve` when applicable | `oyst-cli quarantine add`; `oyst-cli rkhunter propupd --confirm`; `oyst-cli rkhunter resolve --confirm` |

Rootkit packs run through orchestrated profiles (Integrity / Suite / Custom), not a separate Scan-tab button. CLI `oyst-cli rkhunter scan` remains available.

rkhunter `--update` / `--propupd` live under **Settings → Maintenance** (not on Scan). Auto-quarantine for malware scans is **Settings → General**.

---

## Reports tab

Master–detail scan history (list + summary + findings). Findings are grouped by pack, message-first, with a render cap and safe actions when a real path or maintenance command applies.

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| Scan list | `history.list` | `oyst-cli history --json` |
| Selected scan detail | `history.get` | `oyst-cli history show <job_id> --json` |
| **Refresh** | `history.list` | `oyst-cli history --json` |
| Refresh on tab visit | `history.list` | `oyst-cli history --json` |
| Finding summary (pack / severity counts; open vs handled badge) | — (from `history.get` findings) | — |
| **Export** / **Export all** (JSON or Markdown; save dialog) | `history.export` / `history.export_all` | `oyst-cli history export <job_id> -o FILE --format json\|md`; `oyst-cli history export-all -o FILE --format json\|md` |
| **Delete** / **Delete all** (confirm) | `history.delete` / `history.delete_all` | `oyst-cli history delete <job_id> --confirm`; `oyst-cli history delete-all --confirm` |
| **Quarantine** (confirm; clamav/maldet + existing file path; patches history when `job_id` set) | `quarantine.add` | `oyst-cli quarantine add <path> [--job-id …]` |
| Disabled **Quarantined** label (after auto/manual quarantine or vault path match) | — (finding `quarantined` flag / vault heuristic) | — |
| **Refresh rkhunter baseline** (confirm; propupd advisories) | `rkhunter.propupd` | `oyst-cli rkhunter propupd --confirm [--json]` |
| **Resolve** (confirm; whitelist script/hidden/SSH advisories; patches history when `job_id` set) | `rkhunter.resolve` | `oyst-cli rkhunter resolve --threat … [--path …] [--message …] [--job-id …] --confirm [--json]` |
| Disabled **Resolved** label (after resolve or overlay match) | — (finding `resolved` flag / overlay heuristic) | — |
| **Quarantine open** / **Resolve open** (one confirm; per-item gates; partial failures reported) | `history.handle_open` | `oyst-cli history handle-open <job_id> --quarantine\|--resolve --confirm [--json]` |
| Resolve open auth | Privilege Concert preflight + one `rkhunter-whitelist set-many` polkit prompt | same CLI path (`history handle-open --resolve --confirm`) |
| Copy path / message | — (clipboard) | — |
| Review manually hint (chkrootkit / unhide / lynis / non-actionable rkhunter) | — | — |

Scan pack result dialog reuses the same finding presentation and actions.

---

## Quarantine tab

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| Entry list | `quarantine.list` | `oyst-cli quarantine list --json` |
| Entry detail | — (from list) | `oyst-cli quarantine show <id> --json` |
| **Refresh** | `quarantine.list` | `oyst-cli quarantine list --json` |
| **Restore** | `quarantine.restore` | `oyst-cli quarantine restore <id> --confirm [--json]` |
| **Restore them…** (bar shown while files flagged by a withdrawn rule are in quarantine) | `quarantine.restore_withdrawn` | `oyst-cli quarantine restore withdrawn --confirm [--json]` (each file checked against today's signatures first; one administrator prompt for the system vault; a file found clean comes back able to run) |
| **Delete** | `quarantine.delete` | `oyst-cli quarantine delete <id> --confirm [--json]` |
| **Delete all…** | `quarantine.delete_all` | `oyst-cli quarantine delete all --confirm [--json]` (every file overwritten, then deleted; one administrator prompt for the system vault) |
| **Verify vault** | `quarantine.verify` | `oyst-cli quarantine verify --json` |
| **Add file** (file chooser) | `quarantine.add` | `oyst-cli quarantine add <path>` |

Quarantine from Reports / Scan finding rows also uses `quarantine.add` when the finding has a real malware-pack file path.

---

## Settings tab

Sidebar navigation (wizard-style ListBox + stack). Section order:

**General → Services → Real-time → Scheduling → Host & audit → Terminal → Maintenance → Security packs.**

Dashboard “Open Settings” (missing required packs) deep-links to **Security packs**; other entry points default to **General**.

### General preferences

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| oyst-cli backend connection status | `config.get` (probe on Settings refresh) | `oyst-cli status --json` / serve health |
| Security news ticker | `config.set ui.security_news` + `news.list` | `oyst-cli config set ui.security_news true\|false`; `oyst-cli news list` |
| News freshness (7/14/30 days) | `config.set ui.security_news_max_age_days` | `oyst-cli config set ui.security_news_max_age_days 7\|14\|30` (default 14); `news list --max-age-days …` |
| News sources (multi-select) | `config.set ui.security_news_sources` + force `news.refresh` | `oyst-cli config set ui.security_news_sources arch,ubuntu,debian,fedora,opensuse,oss-security[,gentoo]`; `news list --sources …` |
| Refresh security news | `news.refresh` | `oyst-cli news refresh [--json] [--sources …]` |
| Remove confirmed threats automatically (on by default) | `config.set quarantine.auto` | `oyst-cli config set quarantine.auto true` |
| Scan backend | `config.set scan.backend` | `oyst-cli config set scan.backend auto\|clamd\|clamscan` |
| Default scan profile | `config.set scan.profile` | `oyst-cli config set scan.profile quick\|…` (Scan tab + CLI default) |
| Clamonacc enable | Real-time switch → `clamonacc.enable/disable` | Services shows status only (no duplicate toggle) |
| Theme | `config.set ui.theme` | `oyst-cli config set ui.theme uq\|gruvbox-dark-hard\|…\|system` (default: `uq`, follows uQ's tokens.json live) |
| Run at startup | `config.set ui.run_at_startup` | `oyst-cli desktop install-autostart` / `remove-autostart` or `config set ui.run_at_startup` |
| Icons + app launcher | (GUI auto on start) | `oyst-cli desktop install` / `install-icons` / `install-launcher` |
| Start minimized | `config.set ui.start_minimized` | `oyst-cli config set ui.start_minimized true` (+ `oysterav --minimized`) |
| Minimize to tray on close | `config.set ui.minimize_to_tray` | `oyst-cli config set ui.minimize_to_tray true` |

Probe tray + autostart: `oyst-cli desktop status --json`. Theme and desktop launch prefs live under **Appearance & desktop** in the General section (scan defaults are a separate group).

### Services

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| Privileged helper Install/Reinstall/Update | `helper.install` | `oyst-cli install-privileged-helper` (via Polkit) |
| Passwordless service control | `auth.grant_service_lifecycle` / `auth.revoke_service_lifecycle` | `oyst-cli auth grant/revoke-service-lifecycle` |
| Per-service on/off (clamd, freshclam-timer, fail2ban, maldet-monitor, schedule-linger) | `services.set` | `oyst-cli services set <name> on\|off` (`freshclam-timer`: full mode = oysterAV user timer `oyst-signatures.timer`, no polkit; lite = distro freshclam unit) |
| Clamonacc unit status (read-only) | `services.status` | Status only — enable/disable under **Real-time** |

Clamonacc under Services is **status-only** (no `services.set` toggle). Paths and on-access enable live under **Real-time** (`clamonacc.*`). See also [Settings Services / Auth](#settings-services--auth-adr-007-wave-2).

### Real-time monitoring

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| Clamonacc enabled switch | `clamonacc.enable` / `clamonacc.disable` | `oyst-cli clamonacc enable` / `disable` |
| Watched paths | `clamonacc.add_path` / `clamonacc.remove_path` | **`oyst-cli clamonacc paths add/remove <path>`** |
| On-access probe subtitle | `clamonacc.status` (details.onaccess) | `oyst-cli clamonacc status --json` |
| Ensure `--fdpass` drop-in | `clamonacc.ensure_fdpass` | `oyst-cli clamonacc ensure-fdpass --confirm` |
| Ensure host prevention | `clamonacc.ensure_prevention` | `oyst-cli clamonacc ensure-prevention --confirm` |
| Ensure VirusEvent | `virusevent.ensure` | `oyst-cli virusevent ensure --confirm` |
| DisableCache (CLI / wizard Harden / health) | `clamav.ensure_disable_cache` | `oyst-cli clamav ensure-disable-cache --confirm` (not a Real-time Settings button) |

### Scheduling

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| Timer status subtitle | `schedule.status` | `oyst-cli schedule status --json` (merged config + systemd + next + linger) |
| Schedule prefs (enabled, profile, frequency, time, weekday, OnCalendar, packs, paths, quarantine, backend, persistent) | `config.set schedule.*` then auto `schedule.apply` | `oyst-cli schedule set …` / `config set schedule.*` then `schedule apply` |
| Schedule backend (timer override) | `config.set schedule.backend` | `inherit` follows General scan backend; or `auto\|clamd\|clamscan` |
| Schedule time (HH:MM) | `config.set schedule.time` | Validated as 24-hour `HH:MM` in GUI and `config set` |
| **Run now** | `schedule.run` | `oyst-cli schedule run [--json]` |
| Pre-apply validation (Custom OnCalendar / Custom packs / HH:MM) | — (GUI) | Same rules as `schedule.apply` validation |
| Linger advisory dialog (once per session when needed) | `schedule.linger` + `schedule.enable_linger` | `oyst-cli schedule linger --json` then `oyst-cli schedule enable-linger` |
| Timer failure hint dialog | — | stderr from `schedule apply`; see `schedule status --json` |

Schedule quarantine/backend are **timer overrides** of General defaults.

### Host & audit

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| Audit trail (recent entries) | `audit.list` | `oyst-cli audit list` (display-only in GUI) |

Firewall and fail2ban controls moved to the **Shield** tab.

### Shield tab

Host firewall + fail2ban posture (managed UFW/firewalld toggle; structured +
firewalld rich-rule Actions).

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| Managed firewall toggle | `firewall.set_enabled` | `firewall ensure-enable`; `firewall ufw disable` / `firewall firewalld disable` |
| Choose / soft-swap backend | `firewall.select`, `firewall.recommend` | `firewall select ufw\|firewalld\|none`; `firewall recommend` |
| Firewall status / Enable (compat) | `firewall.status`, `firewall.ensure_enable` | `firewall status`; `firewall ensure-enable --confirm` |
| Rules list / refresh / remove | `firewall.rules`; `firewall.ufw_rule` / `firewall.ufw_batch` | `firewall rules`; `firewall ufw delete …`; `firewall ufw batch --rule=… --confirm` |
| Add one or many UFW rules | `firewall.ufw_batch` | `firewall ufw batch --rule='{"action":"allow","port":"443","proto":"tcp"}' --confirm` |
| UFW defaults | `firewall.ufw_default` | `firewall ufw default …` |
| firewalld port/service + reload | `firewall.firewalld_port`, `firewall.firewalld_service`, `firewall.firewalld_reload` | `firewall firewalld …` |
| firewalld rich-rule add/remove | `firewall.firewalld_rich_rule` | `firewall firewalld rich-rule add\|remove …` |
| fail2ban service | `services.set` | `services set fail2ban on\|off` |
| Jails enable/disable | `fail2ban.status`, `fail2ban.jail_enable`, `fail2ban.jail_disable` | `fail2ban status`; `jail-control enable\|disable` |
| Reload / clear bans | `fail2ban.reload` | `fail2ban reload [--unban] --confirm` |
| Banned list + unban | `fail2ban.banned`, `fail2ban.unban` | `fail2ban banned`; `fail2ban unban …` |
| Check-up privacy fixes (0.20.0) | `hardening.set` | `hardening set netid-on\|off`, `announce-off\|on`, `browser-dns-on\|off`, `browser-privacy-on\|off`, `dns-quad9\|adguard\|cloudflare\|network` |
| "What the internet sees" (opt-in) | `config.set firewall.self_test` | `oyst-cli config set firewall.self_test true` (row `selftest` in `firewall overview`) |
| Open in a sandbox | none (Dolphin service menu, CLI) | `oyst-cli sandbox run PATH [--network] [--dry-run]` |

### Terminal

Persistent session transcript for oysterAV / `oyst-cli` actions (structured by default; optional raw).

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| Transcript viewer (poll while visible) | `terminal.list` | `oyst-cli terminal list [--raw\|--all-layers] [--json]` |
| Show raw output (autosave) | `config.set ui.terminal_show_raw` | `oyst-cli config set ui.terminal_show_raw true\|false` |
| Clear log (confirm) | `terminal.clear` | `oyst-cli terminal clear --confirm` |
| Export (.txt / .jsonl) | `terminal.export` | `oyst-cli terminal export -o FILE --format txt\|jsonl` |

### Maintenance

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| **Update all** | `updates.apply` (+ privilege preflight) | **`oyst-cli updates apply [--json]`** (check → package upgrades → signatures/definitions → rkhunter propupd). Expander lists pipeline steps with per-item Run. |
| **Install runtime and update signatures** | `runtime.bootstrap` | **`oyst-cli runtime bootstrap`** (outside Update all) |
| **Maintenance only** | `maintenance.bootstrap` | `oyst-cli maintenance bootstrap` |
| **Post-update maintenance** | `maintenance.post-update` | `oyst-cli maintenance post-update` |
| **Update rkhunter data** | `rkhunter.update` | `oyst-cli rkhunter update [--json]` |
| **Refresh rkhunter baseline** (confirm dialog) | `rkhunter.propupd` | `oyst-cli rkhunter propupd --confirm [--json]` |
| Last run status | — (GUI label) | Inspect bootstrap/maintenance CLI output |
| **Run setup wizard** | Opens SetupWizard | Step through wizard, or use Auto-Install |

Maintenance only may include rkhunter propupd as part of the bundle without the discrete-confirm modal. Update rkhunter data refreshes rkhunter files only (not ClamAV signatures).

### Security packs

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| Pack list by tier | `pack.doctor` | `oyst-cli doctor --json` or `oyst-cli packs list --json` |
| Origin (Private/System) + description + path + version | `pack.doctor` + `runtime.status` | `oyst-cli doctor --json`; `oyst-cli runtime status --json` |
| **Install** / **Install to runtime** | `pack.install` / `runtime.install` | `oyst-cli packs install <name>` / `runtime install <name>` |
| **Install All** | full: `runtime.install` (`packs=[…]` selected); lite: `setup.run` (`packs=[…]`, skip harden/schedule/bootstrap) | `oyst-cli runtime install <pack>…` / batch via `setup run` / `packs install` (priority: required → recommended → optional) |
| **Remove** (private only) | `runtime.remove` | `oyst-cli runtime remove <name> --confirm [--progress]` |
| AUR confirm dialog | `pack.install(confirm_aur=true)` | `--confirm-aur` flag (once up front for Install All) |

System PATH and private runtime both count as installed. Remove deletes only a private copy.

Settings Scheduling is the GUI editor for `[schedule]`; Apply materializes `oyst-scan.timer`.

### Setup

| GUI feature | RPC / client | CLI equivalent |
|-------------|--------------|----------------|
| **Run setup wizard** (under Maintenance) | Opens SetupWizard | Step through wizard, or use Auto-Install |
| **Auto-Install** (wizard welcome) | `setup.run` with `firewall_backend` (single concert) | **`oyst-cli setup run --enable-linger [--firewall-backend=…] --confirm`** |
| **Firewall** (wizard page) | `firewall.recommend`, `firewall.select` | `firewall recommend`; `firewall select ufw\|firewalld\|none --confirm` |
| **Host hardening** (wizard) | `setup.run` (`harden_include` + optional `firewall_backend`) | `oyst-cli setup run --skip-packs --skip-bootstrap --skip-schedule [--firewall-backend=…]` |

---

## Setup wizard (7 pages)

Pages: Welcome → Security packs → Preferences → Scheduling → **Firewall** → Host hardening → Ready.

| Wizard page / action | GUI RPC composition | CLI equivalent |
|----------------------|---------------------|----------------|
| Auto-show gate | `setup.status` + `status` | `oyst-cli setup check --json` |
| Auto-Install (welcome) | `setup.run` (`enable_linger`) | **`oyst-cli setup run --enable-linger`** |
| Security packs — status / refresh | `pack.doctor` + `setup.status` + `runtime.status` | `oyst-cli doctor --json`; `setup check`; `runtime status` |
| Security packs — per-pack install | `pack.install` / `runtime.install` | `oyst-cli packs install` / `runtime install` |
| Security packs — Continue anyway | `config.set setup.skipped_steps` | Honored by `setup.status` / `setup check` once setup is marked complete |
| Security packs — Install runtime and update signatures | `runtime.bootstrap` | **`oyst-cli runtime bootstrap`** or `setup run` |
| Security packs — Maintenance only | `maintenance.bootstrap` | `oyst-cli maintenance bootstrap` |
| Preferences (auto-quarantine) | `config.set quarantine.auto` on finish | `setup run --auto-quarantine` or `config set quarantine.auto` |
| Install scheduled scan timer (profile / frequency / time) | `schedule.apply` | `setup run` or `schedule apply` |
| Linger prompt | `schedule.enable_linger` (Auto-Install via `setup.run`; manual Install may prompt) | `setup run --enable-linger` / `schedule enable-linger` |
| Finish / mark complete | `config.set setup.completed` (+ `setup.completed_install`) via `setup.run` | Automatic on successful `setup run` when security blockers pass |
| Ready summary checklist | — (GUI) | — |
| Cancel | — (no mark complete) | Do not run `setup run`; or `setup run --no-mark-complete` |
| Open Scan (Ready) | navigate only (`mark_complete=False`) | Does not set `setup.completed` |

**Setup gate (`setup.status` / `setup check`):** `needs_attention` when incomplete, missing required packs (unless `required_packs` skip honored), `missing_signatures`, `helper_missing` (helper absent or policy outdated), or `install_mismatch` (`setup.completed_install` ≠ current `oyst_core` path; legacy empty fingerprint only mismatches when helper/signatures already need attention). Shared XDG means completion is per-user, not per-package install — fingerprint catches install moves.

**Hard vs soft complete:** Failed `packs-gate`, `maintenance-bootstrap`/`maintenance`, `signatures`, `harden-clamd`, firewall ensure/select/install, and linger (when requested) block `setup.completed`. Schedule and other harden-* remain soft UI warnings.

**Auto-Install defaults:** quick profile, daily at 02:00, linger enabled, full runtime
bootstrap path, hardenings + firewall in **one** admin authentication (`setup.run`
with `firewall_backend` from the Firewall page). Preference
`firewall.managed_backend` is saved only when select/ensure succeeds.
Firewall toggle is independent of harden. Soft-fails surface as “completed with warnings.”
bootstrap, safe ClamAV/rkhunter hardenings (clamd, fdpass, VirusEvent, DisableCache),
and SSH-safe firewall enable when UFW/firewalld is available. On-access prevention
stays on Settings → Real-time after path selection. Step-through Scheduling widgets
apply only when you install the timer manually on that page.

**Preferred first-run path:**

```bash
oyst-cli setup check --json
oyst-cli setup run --confirm-aur --enable-linger --confirm --json
oyst-cli status assess --json
```

---

## RPC methods used by GUI → CLI

RPC methods invoked from GTK widgets (via `OystClient`) have CLI commands. Dashboard already uses `status.assess`. Scan cancel uses `job.cancel`. CLI-only extras (`job.clear`, `schedule.install`, `runtime.update`, `clamonacc.start`/`stop`, `virusevent.status`, …) are omitted here.

| RPC method | CLI |
|------------|-----|
| `status` | `oyst-cli status --json` |
| `status.assess` | `oyst-cli status assess --json` (Dashboard health banner) |
| `history.list` | `oyst-cli history --json` |
| `history.get` | `oyst-cli history show <job_id> --json` |
| `finding.do` | `oyst-cli finding do` |
| `history.handle_open` | `oyst-cli history handle-open` |
| `history.delete` | `oyst-cli history delete` |
| `history.delete_all` | `oyst-cli history delete-all` |
| `history.export` | `oyst-cli history export` |
| `history.export_all` | `oyst-cli history export-all` |
| `quarantine.list` | `oyst-cli quarantine list --json` |
| `quarantine.restore` | `oyst-cli quarantine restore <id> --confirm` |
| `quarantine.restore_withdrawn` | `oyst-cli quarantine restore withdrawn --confirm` |
| `quarantine.delete` | `oyst-cli quarantine delete <id> --confirm` |
| `quarantine.delete_all` | `oyst-cli quarantine delete all --confirm` |
| `quarantine.verify` | `oyst-cli quarantine verify --json` |
| `quarantine.add` | `oyst-cli quarantine add --confirm` |
| `pack.doctor` | `oyst-cli doctor --json` |
| `pack.install` | `oyst-cli packs install <name>` |
| `job.start` | `oyst-cli scan [paths] [--profile] [--quarantine --confirm]` |
| `job.cancel` | `oyst-cli job cancel [--force]` |
| `job.status` | `oyst-cli job status --json` |
| `rkhunter.update` | `oyst-cli rkhunter update` |
| `rkhunter.propupd` | `oyst-cli rkhunter propupd --confirm` |
| `rkhunter.resolve` | `oyst-cli rkhunter resolve --threat … --confirm` |
| `config.get` | `oyst-cli config get [key] [--json]` |
| `config.set` | `oyst-cli config set <key> <value>` |
| `setup.status` | `oyst-cli setup status --json` |
| `setup.run` | `oyst-cli setup run --confirm` (GUI Auto-Install on wizard welcome) |
| `schedule.apply` | `oyst-cli schedule apply` |
| `schedule.status` | `oyst-cli schedule status --json` |
| `schedule.run` | `oyst-cli schedule run --json` |
| `schedule.linger` | `oyst-cli schedule linger --json` |
| `schedule.enable_linger` | `oyst-cli schedule enable-linger` |
| `runtime.status` | `oyst-cli runtime status --json` |
| `runtime.install` | `oyst-cli runtime install` |
| `runtime.remove` | `oyst-cli runtime remove <name> --confirm` |
| `runtime.bootstrap` | `oyst-cli runtime bootstrap` |
| `maintenance.bootstrap` | `oyst-cli maintenance bootstrap` |
| `maintenance.post-update` | `oyst-cli maintenance post-update` |
| `updates.check` | `oyst-cli updates check [--json]` (includes oysterAV GitHub Release) |
| `updates.apply` | `oyst-cli updates apply [--json]` |
| (uQ Security island) | `oyst-cli updates definitions [--json]` — ClamAV, fangfrisch feeds, YARA, maldet sigs as the user; no packages, no password, no rkhunter file record |
| — (CLI) | `oyst-cli version [--check] [--json]` |
| `clamav.clamd.ensure` | `oyst-cli clamav clamd ensure` |
| `services.status` | `oyst-cli services status --json` |
| `services.set` | `oyst-cli services set <name> on\|off [--boot]` |
| `auth.status` | `oyst-cli auth status --json` |
| `helper.install` | `oyst-cli install-privileged-helper` |
| `auth.grant_service_lifecycle` | `oyst-cli auth grant-service-lifecycle` |
| `auth.revoke_service_lifecycle` | `oyst-cli auth revoke-service-lifecycle` |
| `desktop.status` | `oyst-cli desktop status --json` |
| `firewall.status` | `oyst-cli firewall status --json` |
| `firewall.set_enabled` | `oyst-cli firewall ensure-enable` / `firewall ufw disable` / `firewall firewalld disable` |
| `firewall.select` | `oyst-cli firewall select ufw\|firewalld\|none` |
| `firewall.recommend` | `oyst-cli firewall recommend` |
| `firewall.ensure_enable` | `oyst-cli firewall ensure-enable --confirm` |
| `firewall.rules` | `oyst-cli firewall rules` |
| `firewall.export` | `oyst-cli firewall export` |
| `firewall.ufw_rule` | `oyst-cli firewall ufw allow\|deny\|limit\|delete` |
| `firewall.ufw_batch` | `oyst-cli firewall ufw batch --rule=… --confirm` |
| `firewall.ufw_default` | `oyst-cli firewall ufw default` |
| `firewall.firewalld_port` | `oyst-cli firewall firewalld add-port\|remove-port` |
| `firewall.firewalld_service` | `oyst-cli firewall firewalld add-service\|remove-service` |
| `firewall.firewalld_reload` | `oyst-cli firewall firewalld reload --confirm` |
| `firewall.firewalld_rich_rule` | `oyst-cli firewall firewalld rich-rule add\|remove …` |
| `fail2ban.status` | `oyst-cli fail2ban status --json` |
| `fail2ban.banned` | `oyst-cli fail2ban banned` |
| `fail2ban.jail` | `oyst-cli fail2ban jail` |
| `fail2ban.unban` | `oyst-cli fail2ban unban <ip> --confirm` |
| `fail2ban.jail_enable` | `oyst-cli fail2ban jail-control enable` |
| `fail2ban.jail_disable` | `oyst-cli fail2ban jail-control disable` |
| `fail2ban.reload` | `oyst-cli fail2ban reload` |
| `audit.list` | `oyst-cli audit list --json` |
| `terminal.list` | `oyst-cli terminal list [--json]` |
| `terminal.clear` | `oyst-cli terminal clear --confirm` |
| `terminal.export` | `oyst-cli terminal export -o FILE --format txt\|jsonl` |
| `clamonacc.status` | `oyst-cli clamonacc status --json` |
| `clamonacc.enable` | `oyst-cli clamonacc enable --confirm` |
| `clamonacc.disable` | `oyst-cli clamonacc disable --confirm` |
| `clamonacc.add_path` | `oyst-cli clamonacc paths add` |
| `clamonacc.remove_path` | `oyst-cli clamonacc paths remove` |
| `clamonacc.ensure_fdpass` | `oyst-cli clamonacc ensure-fdpass --confirm` |
| `clamonacc.ensure_prevention` | `oyst-cli clamonacc ensure-prevention --confirm` |
| `virusevent.ensure` | `oyst-cli virusevent ensure --confirm` |
| `clamav.ensure_disable_cache` | `oyst-cli clamav ensure-disable-cache --confirm` |
| `news.list` | `oyst-cli news list [--json] [--sources …] [--max-age-days …]` |
| `news.refresh` | `oyst-cli news refresh [--json] [--sources …]` |

Enforced by `tests/test_cli/test_gui_cli_parity.py` and `tests/test_cli/test_rpc_parity.py`.

---

## Settings Services / Auth (ADR-007 Wave 2)

| GUI feature | RPC / CLI |
|-------------|-----------|
| Per-service on/off (+ boot) | `services.set` / `oyst-cli services set` |
| Service status refresh | `services.status` |
| Helper status | `auth.status` / `helper-status` |
| Helper install / reinstall | `helper.install` → Polkit (`pkexec oyst-cli install-privileged-helper`) |
| Passwordless grant/revoke toggle | `auth.grant_service_lifecycle` / `auth.revoke_service_lifecycle` → Polkit |

Elevation stays in `oyst_core` (not the GTK process). ADR-002 forbids `pkexec` in
`oysterav/`; CI greps for GUI security subprocesses.

---

## CLI-first / advanced (permanent — not full GUI)

These stay **permanent CLI-first** by design (ADR-007 Wave 4 residual). GUI may show
status or a narrow action only; full DSL remains `oyst-cli` unless a future ADR
reopens the surface.

| Capability | CLI | GUI surface |
|------------|-----|-------------|
| Setup gate / reset | `setup.status`, `setup.reset` | `setup check`; `setup reset --confirm`; Maintenance “Run setup wizard” calls `setup.reset` then opens wizard |
| Firewall plan file / nftables mutation | `firewall plan`; (nft none) | Permanent CLI-first; Shield has structured + rich-rule for UFW/firewalld |
| Deep pack ops | `fangfrisch`, `lynis audit`, `maldet scan`, `chkrootkit`, `unhide`, `freshclam update` | Packs list install/remove; Scan profiles; not full pack CLIs |
| Privileged helper / auth grant | `install-privileged-helper`, `auth grant/revoke-service-lifecycle` | Services: Install button + passwordless switch (`helper.install` / `auth.grant*` / `auth.revoke*`) |

Parity discovery: `test_gui_cli_parity` walks AST for both `client.foo()` calls and
bound-method references (`run_in_thread(self.client.foo, …)`).

See [pack-commands.md](pack-commands.md) for the full pack inventory.

---

## Apps that save files (other programs asking oysterAV to look)

Download managers, app stores, game libraries and Windows app installers (Hauler, appOFholding,
romforge, uQexec, GutCheck for freshly cloned repos) check
what they save by running **`oyst-cli scan <absolute-path>… --ndjson`**. This is the whole
contract they rely on; it needs no running GUI and no extra flag.

| Piece | Behavior |
|-------|----------|
| Input | One or more **absolute** paths (files or folders), no `--profile` needed (the default is fine). Relative paths are the caller's mistake, not oysterAV's. |
| stdout | `{"event":"progress",…}` lines, then one `{"event":"result","clean":bool,"findings":[{"path","threat_name"}],"pack_errors":[{"error"}],…}` line. Callers read the **last** `result` line and ignore unknown events and keys. |
| Exit 0 | Clean (`clean: true`, no `pack_errors`) |
| Exit 1 | Threats found, also when oysterAV already quarantined them: `findings` names the file (`path`), `threat_name` and `quarantined` |
| Exit 2 | Error: no `result`, or `pack_errors` set; the first stderr line is the reason to show |
| Exit 3 | Job busy: another oysterAV job is running and this one can't run beside it. Callers **wait and ask again** (they use 5 s, about 60 times) rather than fail. Since 0.21.0 a plain check of named paths (no `--quarantine`, only the ClamAV/YARA packs, which is what these callers send) runs **beside** a long job instead, so they rarely see it |
| Exit 5 | Required pack (ClamAV) missing |
| Clean vs unknown | Only an exit-0 `clean: true` answer is "clean". Anything else is "threat" or "could not check", never silently treated as clean |
| Quarantine | Callers never pass `--quarantine` and never move or delete the file themselves. Since 0.28.0 oysterAV itself removes a **confirmed** threat at once (known malware by name, unless `quarantine.auto` is off) and tells the person. The answer is still exit 1 with `clean: false`, and that finding has `"quarantined": true`: the file is no longer at its path. Anything less certain stays where it is and is chosen in oysterAV |
| Testing | Callers take the CLI path from an environment variable (`HAULER_OYST_CLI`, `APPOFHOLDING_OYST_CLI`, `ROMFORGE_OYST_CLI`, `UQEXEC_OYST_CLI`) so their tests can use a fake script that prints the lines above |

Each of those apps keeps its own setting (off, warn or block; or on and off) for what to do
with a verdict, and says plainly when oysterAV is not installed. A change to the lines or
exit codes above breaks them, so treat it as a contract change.

**Side checks (0.21.0, `oyst_core/side_check.py`).** While a long job (a scheduled scan) holds the
job lock, such a check shares the long job's warm scan engine. It never restarts the engine (it
reuses it when the engine looks at least as deep as the check asks, else checks its paths with
clamscan once), never changes the engine's CPU weight (beside a scheduled scan it gets idle CPU
too), never touches the job lock or its progress, and the long job's Cancel does not stop it. If
the long job's unit ends and takes a plain clamd with it mid-check, the check asks once more.
A long scan that needs other engine settings waits for running side checks (up to 10 min) before
it restarts the engine.

## Threat check-up (`oyst-cli check run`)

Reads what starts on its own (your autostart files and user services, shell and environment
files, crontabs, system autostart, units, profile.d, cron.d, udev `RUN`, `ld.so.preload`,
`authorized_keys`), the running programs, and the monthly rootkit check's result
(`/var/lib/oysterav/rootkit.json`, written by `oysterav-rootkit.timer`). No password; a few hundred
small files and one pass over `/proc`. `--scan` also hands the programs that matter (flagged items,
start-up programs in places you can write to, deleted or memfd programs) to the scan engine, and to
the YARA rules when they are on.

Since 0.18.0 it also reads:

- **AUR packages** (`packages`): foreign packages (`pacman -Qmq`) against Arch's published lists
  of the July 2025 and June 2026 AUR malware waves (`oyst_core/threat_data/aur_campaigns.json`,
  refreshed by `scripts/refresh_aur_campaigns.py`). Built inside the attack window (from
  `pacman.log`) is a warning, outside it a note. Also the June 2026 fake `~/.local/bin/sudo`, any
  program named like a password prompt in a folder you can write to, and the npm packages that
  carried the payload (bun's cache; npm's cache index with `--scan`). `--online` also asks the
  AUR RPC who maintains each package now: a new maintainer is a warning, orphaned or gone a note.
- **System files** (`integrity`): the last weekly sweep (`oysterav-integrity.timer`, root, idle,
  mains power only; `/var/lib/oysterav/integrity.json`). `pacman -Qkk` compares every package
  file's SHA-256 with the package's mtree; a changed program outside `/etc` is a warning. Also
  SUID/SGID files no package owns, `hidden_*` eBPF maps, and unowned programs in `/usr/bin` (note).
  Other system trees (chroots, container roots) are listed, not walked.
- **Accounts and services** (0.19.0, from the same sweep): accounts with an empty password,
  `NOPASSWD` sudo rules, and system services listening on a non-loopback port that
  `systemd-analyze security` rates above 8 of 10.
- **File permissions** (`permissions`, 0.19.0): `~/.ssh`, `~/.gnupg`, keyrings and password
  stores readable by others, secrets files (`.env`, keys) readable by others, and folders on
  `PATH` or in autostart that others can write. A home walk is capped at 60,000 entries.
- **Flatpak apps** (`apps`, 0.19.0): apps whose permissions plus overrides (system, then user,
  `!` negates) reach `host`, `host-os`, `host-etc` or the whole home; `devices=all` and the
  session bus are noted.
- **User services** (`services`, 0.19.0): your own systemd units listening on the network with
  an exposure score above 8.
- **Browser extensions** (`browser`): Firefox-family `extensions.json` and Chromium-family
  `Preferences`. Side-loaded, unsigned or unpacked extensions are warnings; access to every
  site is a note.

| Piece | Behavior |
|-------|----------|
| JSON | `{"ok", "rows":[{"group","id","title","state","detail","action"}], "counts":{"warn","info"}, "startup_total", "process_total", "packages_total", "extensions_total", "scanned", "switched_off":[{"id","name","source","kind","command"}], "undo":[{"title","detail","action"}]}`. Only rows that need a look; `state` is `warn` or `info`. |
| Fixes | `action` is `startup-off-<12 hex>` on your own warn items: `oyst-cli hardening set ACTION --dry-run|--confirm`. It moves the file aside (kept under `~/.local/share/oysterav/startup-off/`); `startup-on-<id>` puts it back. `perm-fix-<id>` removes others' access (old mode logged in `perm-fixes.json`, `perm-undo-<id>` restores it); `flatpak-tight-<id>` adds a user override taking away the wide file access (devices are left alone; the old override is backed up, `flatpak-undo-<id>` restores it). `undo` lists what can be put back. System items are never touched; they say how to remove them. |
| uQ | System tab, "Threat check-up" card (`check` command; fixes through `harden-set`). |

### Extra YARA rules (`oyst-cli yara on|off|update|status`)

Off by default. `on` downloads YARA Forge's core set, keeps only rules about Linux threats (and the
private rules they use), compiles them once with `yarac` into
`~/.local/share/oysterav/yara/linux.yarc`, and sets `yara.enabled`. Quick and full scans then add
the `yara` pack (two threads, files over 64 MB skipped, symlinks not followed); a match is a medium
finding and is never quarantined automatically. `quarantine allow` silences a misfiring rule.
"Update all" refreshes the rules while they are on; a failed download keeps the old rules.

---

## Known GUI ↔ CLI behavioral differences

| Topic | GUI | CLI |
|-------|-----|-----|
| Setup | 7-page wizard (Welcome→…→Ready) with Host hardening + granular RPC calls | Single `setup run` batch workflow |
| Failure UX | Copy-to-clipboard command dialogs | Commands are run directly; use `--json` for scripting |
| AUR installs | Per-pack modal confirm | `--confirm-aur` on install/setup |
| fail2ban unban | MessageDialog before RPC | `--confirm` required |
| Update all | MessageDialog (notes rkhunter propupd) | `updates apply --confirm` |
| Quarantine add | File picker (findings use dialog) | `quarantine add --confirm` |
| RPC confirms | UX dialogs in GUI; not an RPC auth flag | `--confirm` is CLI footgun prevention only |
| data paths | Uses `~/.local/share/oysterav` (hardcoded; ignores `XDG_DATA_HOME`) | Same |

---

## Audit parity

Sensitive mutations log to the security audit trail from core functions (`set_config_value`, quarantine restore/delete, schedule install/enable-linger) so CLI and RPC paths behave identically. Query with `oyst-cli audit list --json`.
