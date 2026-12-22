# oyst-cli Command Reference

Quick reference for internal production use. All commands support `-v` / `--verbose` on the root group.

## First run

```bash
oyst-cli setup check --json          # wizard gate: exit 1 if attention needed
oyst-cli setup status --json         # completion state + missing packs
oyst-cli setup run --confirm --json            # guided batch setup (wizard equivalent)
oyst-cli setup run --confirm --enable-linger   # also enable linger when schedule advises it
oyst-cli setup run --confirm --skip-harden     # omit safe ClamAV/rkhunter host hardenings
oyst-cli setup run --dry-run --json            # print privilege plan only
oyst-cli firewall ensure-enable --confirm  # SSH-safe UFW/firewalld enable (honors firewall.managed_backend)
oyst-cli firewall select ufw --confirm     # soft-swap; installs package in same auth if missing
oyst-cli firewall recommend --json         # distro recommendation + detect
oyst-cli firewall ufw disable --confirm    # managed Off (UFW)
oyst-cli firewall firewalld disable --confirm  # managed Off (stop firewalld; does not disable unit)
oyst-cli setup reset --confirm       # clear completion to re-run setup
oyst-cli status assess --json
```

Guided setup mirrors the GTK setup wizard: doctor → pack install → bootstrap → preferences → schedule → mark complete (only when steps succeed).

Flags:

- `--skip-packs` — skip pack installation
- `--skip-schedule` — skip timer install
- `--skip-bootstrap` — skip bootstrap steps
- `--confirm-aur` — auto-confirm AUR installs
- `--auto-quarantine` / `--no-auto-quarantine` — set auto-quarantine default (current config kept if omitted)
- `--enable-linger` — enable user lingering when schedule reports it off
- `--no-mark-complete` — run steps without setting `setup.completed`
- `--maintenance-only` — maintenance bootstrap without full runtime install

## Desktop (GUI autostart / tray)

```bash
oyst-cli desktop status --json
oyst-cli desktop install                   # user icons + applications launcher
oyst-cli desktop install-autostart [--minimized]
oyst-cli desktop remove-autostart
oyst-cli config set ui.run_at_startup true   # also writes XDG autostart
oyst-cli config set ui.start_minimized true  # rewrites Exec --minimized if autostart on
oyst-cli config set ui.minimize_to_tray true
oysterav --minimized                         # start GUI hidden (tray)
```

Autostart file: `~/.config/autostart/io.github.asafelobotomy.OysterAV.desktop`.

## Config

```bash
oyst-cli config show --json                  # {path, values, schema}: every setting a UI may edit
oyst-cli config set scan.max_files 500 --json
oyst-cli config set scan.max_files 500 --dry-run --json   # check the value, change nothing
oyst-cli config get [key] --json
oyst-cli config path
```

`config show --json` prints the value of each setting next to its schema (`key`, `group`, `label`,
`kind` = `bool|choice|int|text|list`, `choices`, `min`, `help`), so a settings page draws a row per
entry and needs no knowledge of the config model. Lists are comma-separated on `config set`.
With `--json` a refused value prints `{"ok": false, "key": ..., "error": ...}` and exits 2; the
file is never half-written. The uQ Settings page follows `~/.config/oysterav/config.toml`.

## Plans (`--dry-run --json`)

Every command that changes something offers `--dry-run`, and with `--json` it prints one
document that uQ Settings shows as its confirmation sheet:

```json
{"summary": "Delete bad.exe for good",
 "changes": [{"label": "bad.exe", "group": "Deleted for good", "detail": "/home/u/bad.exe (Win.Test)",
              "bytes": 8, "reversible": false}],
 "would_refuse": false, "reason": ""}
```

`label` is required; `group`, `detail`, `bytes` and `reversible` are optional. A plan with
`would_refuse: true` says why in `reason`. Commands that already printed a dry-run document
(`scan`, `quarantine restore|delete`) keep their own keys and add these. Covered:
`config set`, `scan` (scanners, folders with a file count, what asks for a password),
`quarantine add|restore|delete|reconcile --delete-orphans`, `services set`.

## Health

```bash
oyst-cli status --json          # raw aggregate status
oyst-cli status assess --json   # severity, issues, recommended_actions
oyst-cli status summary --json  # cheap ok/warning/threat for status bars (see below)
oyst-cli status folder ~/Downloads --json  # for file managers: flagged files, last scan, watched
oyst-cli doctor --json
```

`status summary` reads only local state (the last scan in history, the signature
database file times and the quarantine vault's row count). It never scans, probes
packs, runs a subprocess or asks for a password, so a status bar can poll it. Fields:
`schema` (1), `state` (`ok` | `warning` | `threat`), `reasons` (short sentences),
`scanning`, `scan_progress` (while a scan runs: `percent` 0-100, `pack`,
`message`, `state`, `started_at`; otherwise null), `last_scan_at`, `last_scan_age_hours`, `last_scan_job_id`,
`last_scan_profile`, `last_scan_state`, `open_findings`, `signature_age_hours`,
`signatures_stale`, `quarantine_count`, `to_handle` (open findings, from the last scan and
real-time protection), `removed` (threats oysterAV removed by itself in the last week), and
`notify_state` with `notify_reasons`: the same as `state` and `reasons` without what oysterAV's
own alerts already told the person, for a desktop that sends messages from this summary.
`threat` means an open threat; `warning` means no scan yet, a failed scan or scanner errors, or missing or
stale (> 48 h) signatures. uQ's quick-settings tile uses it (`uq/README.md`).

## Alerts

`oyst-cli alerts list|show|do` is what oysterAV did about a threat, or needs you for:
[When oysterAV finds a threat](../user-guide/threats.md).

## Updates and known issues

```bash
oyst-cli status updates --json      # the last hour's result, or a new check
oyst-cli status updates --refresh   # check now
```

Read-only, no password, Arch only (`supported` is false without pacman). It reports how
many updates are waiting (`checkupdates` from pacman-contrib, which asks the package
servers without touching the real database; else `pacman -Qu`, which only knows the
last sync), the days since the last full update (pacman's log), the waiting updates
that are security-sensitive (kernel and firmware, browsers, system core, desktop,
security tools: `SENSITIVE` in `oyst_core/updates_check.py`), and installed packages
that Arch's security tracker marks as fixed in a newer version. `state` is `ok`
(nothing waiting), `info`, `warn` (a known issue, or a sensitive update with the last
full update a week or more ago) or `unknown`. The tracker is thinly maintained, so an
empty `known_issues` is not proof that nothing is wrong; tracker entries with no fix
are left out because many are stale. The result is cached for an hour.

## System hardening

```bash
oyst-cli status hardening --json                 # read-only checks, no password
oyst-cli hardening set apply --dry-run --json    # plan: which kernel settings would change
oyst-cli hardening set apply --confirm --json    # write oysterAV's sysctl, modprobe and coredump drop-ins
oyst-cli hardening set revert --confirm --json   # remove them (old values return at reboot)
```

`status hardening` reads only files (`/proc`, `/sys`, `/run`, `/etc`, pacman's database):
disk encryption, extra root accounts, the docker group, auto-login, uQ's idle lock, the SSH
server's sign-in settings, CPU microcode, fwupd, rarely used kernel modules, crash dumps, app
confinement (AppArmor or SELinux enforcing), Secure Boot, kernel lockdown, CPU flaw
mitigations, auditd, USBGuard, and 29 kernel settings from the KSPP / distro hardening guides
that don't break a desktop (`oyst_core/hardening.py`; `kernel.sysrq` is checked as a bitmask).
`apply` writes `/etc/sysctl.d/90-oysterav-hardening.conf`, a modprobe drop-in that blocks 26
rarely used network protocols, filesystems and drivers, and a coredump drop-in that keeps the
crash log but not program memory. Each check
is `ok`, `warn`, `info` or `unknown` (unreadable here) with a `detail` and a `fix`.
`hardening set` goes through `oyst-helper sysctl-harden` (polkit action
`io.github.asafelobotomy.helper.sysctl-harden`): the helper computes the file
itself, so the caller can't choose keys or values, and a setting already stricter
than oysterAV's keeps its value. Revert removes only a file oysterAV wrote.
A setting the kernel combines with its `default` twin (redirects, `rp_filter`) is
written for both, so new network interfaces get the safe value too.

## Firewall check-up and VPN leaks

```bash
oyst-cli status leaks --json                          # VPN leak checks only (uQ's VPN popup)
oyst-cli hardening set fw-defaults --dry-run --json   # plan for "Use safe defaults"
oyst-cli hardening set fw-defaults --confirm --json
oyst-cli hardening set ssh-limit --confirm --json     # UFW: allow 22 -> limit 22/tcp
```

`firewall overview --json` carries `checks` (the Firewall tab's check-up) and `blocked`
(the last 24 hours of `[UFW BLOCK]` / firewalld `filter_*_REJECT|DROP` kernel log lines:
count, busiest ports and sources; `readable: false` when the user can't read the journal).

Firewall checks (`oyst_core/net_fw_checks.py`): UFW filters IPv6 (`IPV6=yes`), incoming
and forwarded connections blocked by default, blocked connections logged, rules open to
anyone, SSH open without a rate limit while an SSH server runs, firewalld's default zone
not `ACCEPT` and not opening a range of 1000+ ports (Fedora Workstation opens
1025-65535), and Docker's published ports skipping the firewall.

VPN leak checks (`oyst_core/net_leaks.py`, only while a VPN carries the default route):
IPv6 routed around the tunnel (`ip route get` of a public IPv6 address), DNS servers
reached outside the tunnel (`resolvectl status`, default-route links), and TunnelVision
(CVE-2024-3661): whether a VPN routing table is consulted before `main`, as
NetworkManager's fix does; wg-quick's `suppress_prefixlength 0` doesn't count.

`fw-defaults` and `ssh-limit` go through `oyst-helper net-fix` (polkit action
`io.github.asafelobotomy.helper.net-fix`): the caller names only the fix, and the helper
reads the firewall again as root to work out the steps (`oyst_core/net_fix_steps.py`).
Turning IPv6 filtering on reloads UFW and adds each saved rule again so it gets its IPv6
twin. `ssh-limit` turns `allow 22/tcp` into `limit 22/tcp` before removing other
unlimited SSH allows, so SSH is never closed in between.

### Privacy fixes and the VPN kill switch

```bash
oyst-cli hardening set dns-quad9 --confirm --json     # or dns-adguard, dns-cloudflare
oyst-cli hardening set dns-network --confirm --json   # back to the network's DNS
oyst-cli hardening set webrtc-on --confirm --json     # webrtc-off removes it
oyst-cli hardening set vpn-protect --confirm --json   # vpn-unprotect puts defaults back
oyst-cli hardening set killswitch-on --confirm --json # killswitch-off removes it
oyst-cli hardening set netid-on --confirm --json      # netid-off removes it
oyst-cli hardening set announce-off --confirm --json  # announce-on puts it back
oyst-cli hardening set browser-dns-on --confirm --json      # browser-dns-off removes it
oyst-cli hardening set browser-privacy-on --confirm --json  # browser-privacy-off removes it
oyst-cli config set firewall.self_test true           # opt-in "what the internet sees" row
```

- Private DNS (`oyst_core/private_dns.py`): `/etc/systemd/resolved.conf.d/90-oysterav-dns.conf`
  with the provider's servers, `DNSOverTLS=yes` (strict), `Domains=~.` and `LLMNR=no`.
- Browser WebRTC policy (`oyst_core/webrtc_policy.py`): Firefox `policies.json` prefs
  `media.peerconnection.ice.default_address_only` and `.no_host` (merged; undo removes only
  these), and `oysterav-webrtc.json` (`WebRtcIPHandling: default_public_interface_only`) in
  the Chromium, Chrome and Brave managed policy folders that exist.
- VPN profiles (`oyst_core/vpn_protect.py`): each NetworkManager `vpn`/`wireguard` profile
  gets `dns-priority -1` and, on NetworkManager 1.48.16 / 1.50.2 / 1.51.6 or later, route
  table 75 with rule `priority 32000 from all table 75` (TunnelVision). Active VPNs reconnect.
- Kill switch (`oyst_core/killswitch.py`): nftables table `inet oysterav_killswitch` lets out
  only loopback, VPN interfaces, the VPN servers, DHCP, IPv6 neighbour discovery, DNS and the
  local network. Servers come from `wg show`, NetworkManager profiles (host names resolved
  when it is turned on) and host routes around a VPN, so connect the VPN before turning it
  on. Files: `/etc/oysterav/killswitch.nft`, `oysterav-killswitch.service` (loads it before
  the network at boot) and NetworkManager dispatcher `90-oysterav-killswitch` (runs
  `oyst-helper net-fix killswitch-refresh` when a VPN comes up). `status leaks --json`
  reports `killswitch`.
- DNS providers: Quad9 (blocks malware), AdGuard (blocks ads, trackers and phishing) and
  Cloudflare (no blocking). Mullvad closed its public DNS on 2 November 2026: a drop-in that
  still names it is a warning (lookups fail) with Quad9 offered.
- What networks learn (`oyst_core/net_identity.py`): reads NetworkManager's merged config;
  `netid-on` writes `/etc/NetworkManager/conf.d/50-oysterav-privacy.conf` (random scan
  addresses, `wifi.cloned-mac-address=stable`, no DHCP hostname, `ipv6.ip6-privacy=2`; the
  wired address is left alone) and runs `nmcli general reload conf`.
- Announcing (`oyst_core/net_quiet.py`): `announce-off` writes
  `/etc/systemd/resolved.conf.d/91-oysterav-quiet.conf` (`MulticastDNS=no`, `LLMNR=no`, and
  whether Avahi was on) and disables Avahi; `announce-on` restores both.
- Browser packs (`oyst_core/browser_privacy.py`): `browser-dns` makes Firefox
  (`DNSOverHTTPS.Enabled: false`) and Chromium-family browsers (`DnsOverHttpsMode: off`)
  use the system's DNS, offered only while private DNS is on. `browser-privacy` turns
  Firefox telemetry and studies off and keeps tracking protection on; Chromium-family:
  `MetricsReportingEnabled: false`, `UrlKeyedAnonymizedDataCollectionEnabled: false`,
  `BlockThirdPartyCookies: true`. Safe Browsing is never touched.
- Check-only rows: programs open to the network vs the firewall (`oyst_core/net_exposure.py`),
  and whether the clock uses NTS (chrony) or plain NTP.
- `firewall.self_test` (off by default): the check-up asks `am.i.mullvad.net/json` for the
  public address and resolves `whoami.akamai.net` to show which DNS server answers, at most
  once an hour (`oyst_core/net_selftest.py`).

## App sandbox

```bash
oyst-cli sandbox run ~/Downloads/App.AppImage           # scan a copy, then run it sandboxed
oyst-cli sandbox run ./setup.sh --network -- --flag     # with network; args after --
oyst-cli sandbox run ./tool --dry-run --json            # what it would get
oyst-cli sandbox clean                                  # delete every sandbox's home
```

The file is copied to `~/.local/share/oysterav/sandbox/NAME/app/`, the copy is scanned
(`oyst-cli scan --ndjson`: exit 0 clean runs it, 1 threat and anything else delete it and
refuse), then it runs under bubblewrap with its own home (`NAME/home`), `/usr` read-only and
only the `/etc` files a program needs, a restricted Wayland display (no screen capture or
clipboard manager, where the compositor supports `wp_security_context_v1`) and the GPU, no
network unless `--network`, no X11, session bus or sound,
and a clean environment (`oyst_core/app_sandbox.py`). AppImages run with
`APPIMAGE_EXTRACT_AND_RUN=1`. Dolphin offers it as "Open in a sandbox (oysterAV)". Windows apps
belong in uQexec, and Flatpak apps are sandboxed already.

## Bootstrap roles

| Goal | Command |
|------|---------|
| Guided first-run (wizard equivalent) | `oyst-cli setup run` |
| Full private runtime + signatures + maintenance | `oyst-cli runtime bootstrap` |
| Signatures / rkhunter baseline only | `oyst-cli maintenance bootstrap` |

## Runtime (Full mode)

```bash
oyst-cli runtime status --json
oyst-cli runtime bootstrap --json [--progress]
oyst-cli runtime install --all [--progress]   # pack name or --all required
oyst-cli runtime install lynis [--progress]
oyst-cli runtime remove lynis --confirm [--progress]   # private runtime only
oyst-cli runtime update
oyst-cli packs install lynis [--progress]   # full mode → private runtime; lite → distro packages
```

## Scans

```bash
oyst-cli scan ~/Downloads --profile quick --json
oyst-cli scan / --profile integrity --confirm --json
oyst-cli scan / --profile integrity --dry-run --json   # plan: scanners, file count, who asks for a password
oyst-cli scan ~/Downloads --ndjson                    # streamed: {"event":"progress",...} lines, then {"event":"result",...}
oyst-cli scan ~/Downloads --quarantine --confirm      # --quarantine moves files: needs --confirm
oyst-cli job status --json
oyst-cli job cancel
oyst-cli job clear                    # clear stuck lock (CLI)
oyst-cli job cancel --force
oyst-cli history --limit 20 --json
oyst-cli history show <job_id> --json
oyst-cli history handle-open <job_id> --confirm
oyst-cli history delete <job_id> --confirm
oyst-cli history delete-all --confirm
oyst-cli history export <job_id> --json
oyst-cli history export-all --json
```

Profiles: `quick`, `full`, `integrity`, `suite` (malware + rootkits then Lynis audit), `custom` (requires `--packs`).

When a scan includes privileged packs (`rkhunter`, `chkrootkit`, `unhide`, `lynis`),
CLI prints a Privilege Concert plan and requires `--confirm` before the single
`scan-concert` polkit prompt. Those packs run first; clamav/maldet follow without
further passwords. See [ADR-009](../adr/009-privilege-concert.md).

## Quarantine

```bash
oyst-cli quarantine list --json
oyst-cli quarantine show <id>
oyst-cli quarantine restore <id> --confirm
oyst-cli quarantine restore <id> --dry-run
oyst-cli quarantine delete <id> --confirm
oyst-cli quarantine delete <id> --dry-run
oyst-cli quarantine verify --json
oyst-cli quarantine reconcile --json
oyst-cli quarantine reconcile --delete-orphans --confirm --json
oyst-cli quarantine add <path> --confirm
oyst-cli quarantine add <path> --dry-run --json
oyst-cli quarantine restore <id> --to ~/Checked --confirm
oyst-cli quarantine restore <id> --even-if-detected --confirm
oyst-cli quarantine purge --json
```

Restore/delete/add require `--confirm` (or `--dry-run` to preview them).

Since 0.9.0 the vault keeps no file as it was found: each one is sealed
(AES-256-GCM, a key per entry) so it cannot run, cannot be opened, and no longer
matches the signature that found it. Entries from older versions are sealed the
first time the vault is opened. See [quarantine design](../security/quarantine.md).

- `restore` first checks the file against today's signatures. While it is still
  detected it stays in quarantine (`"still_detected": true` in `--json`);
  `--even-if-detected` restores it anyway. A restored file never has permission
  to run. `--to DIR` restores into another folder you own.
- `restore --stop-flagging` restores the file whatever the check says and
  remembers its SHA-256, so no scan or real-time event reports that exact file
  again (any change to it and it is reported as before). `quarantine allowed`
  lists these files and `quarantine forget <sha256> --confirm` flags one again.
- Entries are deleted for good after `quarantine.keep_days` (90; 0 keeps them)
  and the oldest go once the vault passes `quarantine.max_mb` (2048; 0 is no
  limit). The scheduled scan and every new quarantine apply this; `purge` does
  it on demand. `list` shows `expires_at` per entry. With tamper protection on
  (the root-owned vault) nothing is removed for size: a full vault refuses new
  files until you delete some.
`verify` reports hash-invalid DB rows and vault orphans (files with no DB row);
`reconcile --delete-orphans --confirm` removes those orphans.

Home / custom scans exclude oysterAV quarantine and maldet `sigs/` / `pub/` trees so
signature packs are not reported as malware. Prefer a system/AUR `chkrootkit` for
integrity profiles when the privileged helper cannot seal a runtime binary.

## Packs

```bash
oyst-cli packs list --json
oyst-cli packs install clamav --confirm-aur
```

Per-pack groups: `clamav`, `freshclam`, `clamonacc`, `fangfrisch`, `rkhunter`, `chkrootkit`, `lynis`, `maldet`, `firewall`, `fail2ban`, `unhide`.

See [pack-commands.md](pack-commands.md) for upstream mapping and [gui-contract.md](gui-contract.md) for GUI→CLI feature parity.

### Privileged pack mutations

Mutating commands require polkit (`oyst-helper`) and are audit-logged:

```bash
oyst-cli clamav clamd ensure --json
oyst-cli fail2ban unban 192.0.2.1 --confirm --json
oyst-cli firewall ufw allow --port 22 --proto tcp --from 192.0.2.0/24 --dry-run
oyst-cli firewall ufw allow --port 22 --proto tcp --confirm --json
oyst-cli firewall ufw enable --confirm
oyst-cli lynis audit --scope container-host --json
oyst-cli maldet monitor status --json
oyst-cli maldet monitor stop --confirm
oyst-cli rkhunter propupd --confirm --json
```

Use `--confirm` (or `--dry-run`) for UFW/firewalld rule mutations, UFW enable/disable/default,
fail2ban unban/jail control/`reload --unban`, rkhunter propupd, rkhunter resolve,
`history handle-open --resolve`, runtime remove, schedule disable, and path removes.
Resolve / handle-open `--resolve` print a Privilege Concert plan before `--confirm`.
Firewall enable checks for an SSH **allow/limit** rule (deny lines do not count) unless `--force-lockout-risk`.
`firewall select` soft-stops the other manager (`systemctl stop firewalld` / `ufw disable`), may install `ufw`/`firewalld` in the same polkit prompt, and does not flush host nftables.
firewalld rich rules must match a small grammar (`rule … port|service … accept|reject|drop`).
UFW `deny`/`delete` of port 22 requires `--force-lockout-risk`.

### Firewall, as uQ Settings' Firewall tab uses it

Positional values only (uQ appends arguments, never options), one password prompt per change, and a
plan with `--dry-run --json`. SOURCE is `anywhere` or an address or network; PORT is `8080` or a range
`1714:1764`. A rule change adds the new rule, then removes the old one, in one helper run.

```bash
oyst-cli firewall overview --json                      # state, default rules, rules, zones; no password
oyst-cli firewall turn on|off --confirm --json
oyst-cli firewall use ufw|firewalld --confirm --json   # same as `select`, with a plan
oyst-cli firewall policy incoming deny --confirm --json
oyst-cli firewall rule add allow 1714:1764 udp anywhere --confirm --json
oyst-cli firewall rule remove deny 3306 tcp 192.168.1.0/24 --confirm --json
oyst-cli firewall rule change allow 8080 tcp anywhere allow 8080 tcp 192.168.1.0/24 --confirm --json
oyst-cli firewall zone port add public 8080/tcp --confirm --json      # firewalld: saved and applied
oyst-cli firewall zone service remove public kdeconnect --confirm --json
```

These guard SSH (port 22) only while it is in use: an SSH server unit is active, or the command runs in
an SSH session. On a desktop with no SSH server, turning the firewall on adds no rule for port 22.

### Apps going online (OpenSnitch)

The firewall above decides what comes in; OpenSnitch decides which apps may connect out. `overview`
needs no password: OpenSnitch keeps its rules in root-only files and tells them only to its window, so
oysterAV listens on the window's socket (`unix:///tmp/osui.sock`) for a second or two, takes the
daemon's settings, rules and recent connections, and closes (`oyst_core/snitch_peek.py`). It does
nothing while OpenSnitch's own window is open. Connections a rule blocked are kept in
`~/.local/state/oysterav/opensnitch-blocked.json`. Changes go through `oyst-helper net-fix snitch-...`.

```bash
oyst-cli firewall apps overview --json                     # state, rules, recently blocked, essentials
oyst-cli firewall apps change on|off --confirm --json      # start/stop opensnitchd (and at boot)
oyst-cli firewall apps change mode-block --confirm --json  # block every app no rule allows
oyst-cli firewall apps change mode-watch --confirm --json  # let apps out unless a rule blocks them
oyst-cli firewall apps change essentials --confirm --json  # allow network, updates, Claude, Tailscale, VPN
oyst-cli firewall apps change app-allow:/usr/bin/foo --confirm --json   # or app-block:/PATH
oyst-cli firewall apps change rule-off:NAME --confirm --json            # rule-on|off|delete:NAME
```

"Block them" is a catch-all deny rule (`zz-oysterav-block-the-rest`), not OpenSnitch's
`DefaultAction: deny`: a connection a rule blocks is listed (one the default drops isn't), and the
default also drops traffic with no app behind it, like kernel WireGuard (Proton VPN). oysterAV's allow
rules carry "precedence" so they win over the catch-all; turning it on gives your own allow rules
precedence too. There are no pop-ups: a blocked app shows under Recently blocked with Allow beside it.
OpenSnitch reloads a rule file only on a write event, so the helper appends a newline after each
atomic write.

## Schedule

Config-driven systemd user timer (`oyst-scan.timer`). Scan semantics live in `[schedule]` config; the timer only holds the calendar.

```bash
oyst-cli schedule show              # config + derived OnCalendar
oyst-cli schedule status --json     # config + live systemd state / next run
oyst-cli schedule set --profile quick --frequency daily --time 02:00 --enabled
oyst-cli schedule set --packs clamav,rkhunter --paths ~/Downloads --apply
oyst-cli schedule change time 03:15 --json             # one setting, applied at once (uQ Settings uses this)
oyst-cli schedule apply             # write/reload units from config
oyst-cli schedule run --json        # one scan from schedule config (timer target)
oyst-cli schedule enable            # set enabled + apply
oyst-cli schedule disable --confirm # set disabled + stop timer
oyst-cli schedule set --disabled --apply --confirm   # same; --confirm required with --disabled --apply
oyst-cli schedule install --profile quick   # compat one-click (defaults + apply; smoke-test on)
oyst-cli schedule template          # print timer unit text
oyst-cli schedule linger --json
oyst-cli schedule enable-linger
```

Prefer `set` / `apply` / `enable` for structured control; `install` is the compat one-click path. Defaults for one-click: **daily at 02:00**, profile **quick**, packs/paths from the profile.

Config keys: `schedule.enabled`, `schedule.profile`, `schedule.packs`, `schedule.paths`, `schedule.frequency`, `schedule.time`, `schedule.weekday`, `schedule.on_calendar`, `schedule.persistent`, `schedule.quarantine`, `schedule.backend`.

## Config

```bash
oyst-cli config path [--json]
oyst-cli config get                  # dump full config (--json)
oyst-cli config get scan.profile
oyst-cli config set quarantine.auto true [--json]
oyst-cli config set scan.max_filesize 50M
oyst-cli config set fangfrisch.providers sanesecurity,interserver
oyst-cli config set clamav.ignore_sigs Sanesecurity.Spam.1
oyst-cli config set rkhunter.disable_tests suspscan
oyst-cli config set lynis.quick true
```

Scan tuning: see [pack-commands.md](pack-commands.md#scan-tuning-configtoml) and
[clamav-yara.md](clamav-yara.md).

## News

```bash
oyst-cli news list --json
oyst-cli news list --refresh --json
oyst-cli news list --sources arch,gentoo --json
oyst-cli news list --max-age-days 7 --json
oyst-cli news refresh --json
oyst-cli news refresh --sources ubuntu,debian --json
```

Selectable security advisory feeds (defaults: Arch, Ubuntu, Debian, Fedora, openSUSE,
oss-security; optional: `gentoo`). Headlines are severity-prioritized then by date, and
limited to a freshness window (`ui.security_news_max_age_days`, default **14**; allowed
`7` / `14` / `30`). Configure with:

```bash
oyst-cli config set ui.security_news_sources arch,ubuntu,debian,fedora,opensuse,oss-security
oyst-cli config set ui.security_news_max_age_days 14
```

## Updates

```bash
oyst-cli version
oyst-cli version --check --json
oyst-cli updates check --json
oyst-cli updates apply --json
```

`version` prints the installed oysterAV release. `version --check` compares it to the
latest [GitHub Release](https://github.com/asafelobotomy/oysterAV/releases) (exit `1` when
newer, `2` on network/API failure).

`updates check` lists oysterAV GitHub Release freshness **and** host package upgrades for
installed packs / enabled related services. `apply` upgrades tracked host packages (when
any), refreshes ClamAV/fangfrisch/rkhunter/maldet definitions, then runs rkhunter propupd.
App upgrades are not auto-installed — open the release page from the check output.

## Helper

```bash
# Prefer a distro/package install so /usr/bin/oyst-cli is root-owned (required for
# Polkit elevation). Dev venv paths cannot be used with pkexec.
sudo oyst-cli install-privileged-helper
# Git checkout on Arch / PEP 668 hosts (embeds checkout; dev only):
sudo uv run oyst-cli install-privileged-helper --dev
# Or install oyst_core for system Python, then reinstall without --dev:
# sudo uv pip install --python /usr/bin/python3 --break-system-packages .
# sudo oyst-cli install-privileged-helper
# or: oyst-cli install-privileged-helper  # prompts via Polkit when packaged
oyst-cli helper-status --json
```

Installs `oyst-helper` and fine-grained polkit actions (`io.github.asafelobotomy.helper.*` via
`pkexec` argv1), including policy **v12** `update-concert` (and earlier `scan-concert`).
Re-run after upgrades when `helper-status` reports an outdated policy.

## Services

```bash
oyst-cli services status --json
oyst-cli services set clamd on --dry-run --json   # the plan, without asking for a password
oyst-cli services set clamd on --boot
oyst-cli services set clamonacc off
oyst-cli services set freshclam-timer on
oyst-cli services set fail2ban on --boot
oyst-cli services set maldet-monitor on
oyst-cli services set schedule-linger on
```

Logical services wrap pack/helper paths (polkit prompts unless a grant is installed).

## Protection

```bash
oyst-cli protection status --json           # on/off, locked settings, what the guard fixed
oyst-cli protection on                      # start the guard, lock today's protection settings
oyst-cli protection off --confirm --reason "testing a game"
oyst-cli services set protection on --confirm --json    # the same switch, as uQ Settings uses it
```

On and off ask for an administrator's password. While protection is on,
`config set` of a locked setting (`clamonacc.*`, `scan.exclude_dirs`,
`clamav.ignore_sigs`, `quarantine.auto|keep_days|max_mb`, `schedule.*`) asks
too. Design and limits: [docs/security/tamper-protection.md](../security/tamper-protection.md).

## Auth (passwordless service lifecycle)

```bash
oyst-cli auth status --json
sudo oyst-cli auth grant-service-lifecycle --confirm [--user "$USER"]
sudo oyst-cli auth revoke-service-lifecycle --confirm
```

Grant installs `/etc/polkit-1/rules.d/49-oysterav-service-lifecycle.rules` so
`systemctl-up` (start/enable/restart for ClamAV and maldet units only) and
`maldet-config` succeed without a password for the named **active local** session.
Stop/disable, fail2ban, firewalld, firewall rules, and package installs still require
auth. Grants expire after **7 days** (systemd timer auto-revokes).

After upgrading oysterAV, reinstall the helper so argv1-scoped polkit actions are current
(policy v10+). Existing grants are rewritten to the narrowed `systemctl-up` scope:

```bash
sudo oyst-cli install-privileged-helper
oyst-cli helper-status --json   # policy_current should be true
```

## Audit

```bash
oyst-cli audit list --limit 50 --json
```

## Terminal (session transcript)

```bash
oyst-cli terminal list --limit 200 --json
oyst-cli terminal list --raw          # structured + raw layers
oyst-cli terminal export -o ~/.local/share/oysterav/exports/terminal.txt --format txt
oyst-cli terminal clear --confirm
```

## RPC server

```bash
oyst-cli serve --foreground   # --foreground kept for compatibility; always foreground
oyst-cli serve --idle-exit 900   # exit when idle (no connections, no active job); 0 = never
```

See [rpc-schema.md](rpc-schema.md) for JSON-RPC v2 methods and authentication.

## Shell completion

Requires `oyst-cli` on `PATH` (packaged/`~/.local/bin` install). After a uv-only
checkout, use the venv binary or prefix with `uv run`:

```bash
# bash (uv checkout)
eval "$(_OYST_CLI_COMPLETE=bash_source uv run oyst-cli)"
# or: eval "$(_OYST_CLI_COMPLETE=bash_source .venv/bin/oyst-cli)"

# zsh
eval "$(_OYST_CLI_COMPLETE=zsh_source uv run oyst-cli)"
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Threats found (scan / pack scan findings only) |
| 2 | Error (runtime/helper/maintenance/setup failures, etc.) |
| 3 | Job busy (another scan already running) |
| 4 | Privilege / AUR / destructive-action confirmation required |
| 5 | Required pack missing |

Click usage errors (unknown options, missing required args) exit **2**. Other
CLI errors (`ClickException`, unexpected exceptions) also exit **2**, never 1, so
code 1 always means threats were found. A missing `--confirm` on a destructive or
privileged command exits **4**. Prefer `--json` and documented flags for scripting.

`oyst-cli setup check` is an exception: it exits **1** when the first-run wizard
should be shown (setup incomplete) and **0** when setup is complete.

## Runtime modes

- **Full** (default): vendored tools under `~/.local/share/oysterav/runtime/`
- **Lite**: system packages only — `oyst-cli config set runtime.mode lite`

See [packaging/lite/README.md](../../packaging/lite/README.md).
