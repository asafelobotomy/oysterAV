# When oysterAV finds a threat

oysterAV acts on what it is sure of, and asks about the rest.

| What was found | What oysterAV does by itself | What you can choose |
|---|---|---|
| **Confirmed threat**: known malware by name | Stops programs running from the file, moves the file to quarantine, tells you | Put it back (oysterAV then asks once whether it is safe; until you say so the next scan removes it again), delete it now, or do nothing: it is deleted after `quarantine.keep_days` (90) |
| Confirmed, but **one rule matched more than 15 files** in a scan | Nothing: that is what a bad signature update looks like | Quarantine all, or decide file by file |
| Confirmed, in a file that **holds other things of yours** (mailbox, database, disk image, over 1 GiB) | Nothing | Quarantine, or "It's safe" |
| Confirmed, in a **system file** | Nothing; a file that is exactly what its package ships is a false alarm | Reinstall its package |
| **Suspicious**: a heuristic, community or YARA rule | Nothing | Quarantine, or "It's safe" |
| Known malware **running without a file** (check-up) | Closes the program | Restart and scan |
| **Rootkit or integrity check**, or protection that can't be kept on | Settles what installed packages explain; tells you the rest | Security, Hardening |

This is the same for every path: scans you start, scheduled scans, the check-up, files other
apps ask about (`oyst-cli scan PATH --ndjson` still answers "threat", never "clean"), and
real-time protection. It does not need you to be signed in; you are told at the next sign-in.
A move that fails is told as "Threat still here", with the reason.

Turn it off with `oyst-cli config set quarantine.auto false`: threats are then only reported.
A scheduled scan can differ (`schedule.quarantine` `on` or `off`). `oyst-cli scan --quarantine
--confirm` is the one way to move everything a scan matched, doubtful matches included.

## Alerts

```bash
oyst-cli alerts list            # what was done or found, with the name each choice needs
oyst-cli alerts do undo ID      # put a removed file back and stop flagging it
oyst-cli alerts do delete ID    # delete it for good
oyst-cli alerts do quarantine ID
oyst-cli alerts do approve ID   # it's safe: not flagged again unless it changes
oyst-cli finding do quarantine threats --confirm   # every open threat at once
```

Notifications come from the user units `oysterav-alerts.path` and `oysterav-alerts.service`
(nothing runs until there is an alert). At sign-in, `/etc/xdg/autostart/oysterav-alerts.desktop`
shows what happened before. To silence them: `systemctl --user mask oysterav-alerts.service`.

Putting back, deleting and approving ask for an administrator's password, because those are what
malware would want to do. An approved file is also written to
`/var/lib/clamav/oysterav-approved.sfp`, so real-time protection lets it be opened again.

## How real-time quarantine works

clamonacc blocks the file for everyone, root included, and clamd's own account can't read a
private home folder. So the handler answers clamd at once and hands the path to root
(`oyst-helper vault realtime`, only for the scanner's account). Root reads the file through a
child that has the scanner's identity, seals a copy into the quarantine, scans that copy again
and removes the original only if the second scan also names known malware and the file hasn't
changed. The same second scan guards `vault take-verified`, for a file your scan found but you
may not delete. Neither needs a password, and both only ever move known malware out of the way.
