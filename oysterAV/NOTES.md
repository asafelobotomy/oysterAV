## 0.29.0 - 2027-01-02

### Bug fixes

- A long scan no longer ends in "RPC failed after send (job.start): timed out". The window waited at most 2 hours for a scan that ClamAV alone may take 2 hours for, so it gave up minutes before the result was saved. It now waits for the scan itself and reads the saved result.
- The tool cards say what happened. Rootkit Hunter, chkrootkit and Lynis each show as running and then done, instead of "Waiting" for the whole scan and "Failed" when the window gave up.
- chkrootkit's "Linux.Xor.DDoS" alarm now names the files behind it. It fires for any program file in /tmp, so files there are a Check, not a threat. The malware's own start-up scripts are still looked for and stay a threat.
- Long threat names no longer push the rows of the Quarantine list out of view.

### New

- **Restore false alarms in one step.** When the publisher of a community rule withdraws it, the files it flagged are marked "rule withdrawn" in Quarantine, and "Restore them…" puts all of them back with one administrator password. Each file is still checked against today's signatures first; one that passes comes back able to run, as it was. Also: `oyst-cli quarantine restore withdrawn`.
- A warning when one community rule flags ten or more files in a scan, on each finding and before you quarantine them all: that nearly always means the rule is wrong.
- Preferences › Scanning › "Longest time one scan may run (hours)", 8 by default. It replaces the fixed 2 hours.
- Files with several names (Flatpak keeps each installed file twice) are checked once per scan.
- Checking many files before a restore loads the signatures once instead of once per file (18 files: 12 seconds instead of 3 minutes).
