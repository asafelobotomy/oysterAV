# Tamper protection (0.10.0)

What keeps oysterAV on, and where that deliberately stops.

## The aim

Malware that runs as you should not be able to switch your antivirus off, loosen
its settings, or get at what it quarantined. An administrator must always be
able to. So every way of weakening protection takes one deliberate step with an
administrator's password, and that step is written down.

## What is protected

| | Before 0.10.0 | Since 0.10.0 |
| --- | --- | --- |
| Quarantined files | In your data folder, readable and writable by you | `/var/lib/oysterav/quarantine`, root only |
| Restore, delete for good | No questions | Administrator's password; restore is checked against today's signatures first |
| Real-time protection, exclusions, scheduled scans, auto-quarantine | `~/.config/oysterav/config.toml` | Locked in `/etc/oysterav/policy.toml`; password to change |
| Scheduled scan | A user timer anyone in the session can disable | A system timer that runs the scan as you |
| A stopped or disabled scanner | Stays off | Put back within five minutes, and recorded |
| A killed scanner | Stays dead | Restarted by systemd in seconds |
| "Stop flagging this file" | A row in your own database | Root's list; password to add or remove |

## The parts

**The system vault.** Handing a file over needs no password: it has to work from
a scheduled scan with nobody signed in, and it only ever adds protection. The
unprivileged side opens the file itself and passes it to `oyst-helper vault add`
on standard input, so root never opens a path a user chose. Restoring goes the
other way round: the helper checks the password (polkit), checks the file
against today's signatures, then streams the plaintext back, and oysterAV writes
the file as you. Root never writes into a home folder, which is what AVGater
(2017) and CVE-2025-69875 (2026) abused in other products. Each user sees and
restores only their own entries, and each has their own size cap.

**The guard** (`oysterav-guard.timer`, every five minutes, as root). It reads
the policy and makes the machine match it: the scanner, real-time protection,
signature updates and the scheduled scan are enabled and running; virus
signatures are fresh; oysterAV's and ClamAV's program files are the ones the
package manager installed (checked once a day). What it put right goes to
`/var/lib/oysterav/tamper.jsonl`, which the desktop shows. It also keeps the monthly rootkit
check (`oysterav-rootkit.timer`: rkhunter, chkrootkit and unhide quick on mains power, result in
`/var/lib/oysterav/rootkit.json`) and the weekly integrity check (`oysterav-integrity.timer`:
`pacman -Qkk` hashes, stray SUID programs, eBPF rootkit maps, on mains power; result in
`/var/lib/oysterav/integrity.json`) switched on.

The guard runs sandboxed at idle priority: read-only system apart from its own state, the
policy and unit drop-ins in `/etc/systemd/system`; read-only homes; no network (it talks to
systemd over the system bus). The rootkit unit is deliberately looser: it keeps the real
`/tmp`, `/dev`, network sockets and kernel module tree in view, because the checkers inspect them.
The integrity unit only reads: read-only system and homes (but the real `/tmp` and `/dev/shm`, which
it walks), Unix sockets only (it can't open a network connection), and only the capabilities to
read every file plus `CAP_SYS_PTRACE` to match `/proc/PID/fd` sockets to services. Since 0.19.0 it
shares the host's network view so it can list listening ports: it also reports accounts with no
password, `NOPASSWD` sudo rules, and network-facing services that `systemd-analyze security`
rates above 8 of 10.

**The policy** (`/etc/oysterav/policy.toml`, root-owned, world-readable). Turning
protection on copies today's values of the protection settings into it. From
then on those values win over your own config file, and `oyst-cli config set`,
the app and uQ Settings ask for a password to change one. Everything else in
your config stays yours.

**The off switch.** `oyst-cli protection off --reason "..."`, or the Tamper
protection switch in the app and in uQ Settings. One password; the reason, the
person and the time are recorded; the desktop shows protection as off until it
is turned on again.

## What it will not do

- It never blocks `pacman -R oysterav` (or `apt remove`, `dnf remove`). Removing
  the package as an administrator works exactly as before.
- It does not hide: no hidden processes, no respawn tricks. Everything is an
  ordinary systemd unit you can list and read.
- It does not set files immutable (`chattr +i`) and loads no kernel module or
  eBPF program to stop root. Root can always stop the guard; that is the
  deliberate step, and the desktop then says protection is off.
- It does not remove system files. A file under `/etc`, `/usr`, `/boot` and the
  like is never taken into quarantine by root on a user's say-so: reinstall the
  package instead.

## Limits

- Someone with the administrator's password, or malware already running as
  root, can turn all of this off. What changes is that it leaves a record and a
  red status instead of happening silently.
- Flatpak and source installs have no system helper: they keep the vault in
  your data folder and have no guard.
- The integrity check trusts the package manager's database; an attacker who is
  root can rewrite that too.

## Files

| Path | Who writes | Who reads |
| --- | --- | --- |
| `/var/lib/oysterav/quarantine/` | root (helper) | root |
| `/var/lib/oysterav/vault.json` | root | everyone (a change counter and a count per user) |
| `/var/lib/oysterav/allowed.json` | root | everyone |
| `/var/lib/oysterav/guard.json`, `tamper.jsonl` | root (guard, helper) | everyone |
| `/etc/oysterav/policy.toml` | root (helper) | everyone |
| `/etc/systemd/system/oysterav-scan.{service,timer}` | root (guard) | systemd |
