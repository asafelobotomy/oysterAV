# Quarantine design (0.9.0)

What the vault promises, and what it does not. Since 0.10.0 a packaged install
keeps the vault under root, out of reach of your own account: see
[tamper-protection.md](tamper-protection.md).

## What is stored

| | Before 0.9.0 | Since 0.9.0 |
| --- | --- | --- |
| File in the vault | Byte-for-byte copy, `.bin` | Sealed container, `.oyq` |
| Can it run or be opened | Yes, after a `chmod` | No |
| Flagged by other scanners, backups, indexers | Yes | No |
| A changed or cut-short file | Found by the SHA-256 check | Refused by the cipher and by the SHA-256 check |
| Left on disk after delete | The malware itself | Ciphertext without its key |

The container (`oyst_core/quarantine_seal.py`) is AES-256-GCM in 64 KiB records.
Each record's nonce carries its position and whether it is the last, so records
cannot be reordered, dropped or appended. The key is random per entry and lives
in `vault.db` next to the file. That is deliberate: the aim is to make the file
inert, the way Windows Defender's fixed-key RC4 does, not to hide it from the
vault's owner. The key is never printed by `list` or `show`.

## What is recorded

Original path, SHA-256, detection name, time, mode, owner, size, modification
time, extended attributes, and what found it (pack, scan job, engine version).

## Restore

Restore is the dangerous direction: AVGater (2017) and CVE-2025-69875 (2026)
both planted files through an antivirus restore. So restore:

1. checks the seal and the SHA-256;
2. checks the file against today's signatures and refuses while it is still
   detected (unless told to restore anyway);
3. opens every folder on the way without following symlinks, refuses a folder
   another user owns, never creates folders and never overwrites;
4. drops setuid, setgid and every execute bit, and puts back only `user.*`
   extended attributes (never file capabilities or security labels).

## Expiry

Entries are deleted after `quarantine.keep_days`.

The size limit `quarantine.max_mb` works differently in the two vaults. In a
personal vault (no tamper protection) the oldest entries go when it is passed;
the newest is never removed for size. In the root-owned vault each user has
that limit to themselves, and a user whose vault is full is refused new files
until they delete some (which asks for an administrator) or entries pass their
keep time. Handing a file over needs no password, so it must not be a way to
delete what is already held. A refusal is written to the protection log
(`vault.full`).

## Limits

- The vault and its database belong to the user, so a program running as that
  user can still delete entries or read the keys. Moving the vault to a
  root-owned service is the next step in the hardening plan.
- Snapshots (snapper, Timeshift) taken before a file was quarantined still hold
  the original. Deleting an entry does not reach into snapshots.
- "Overwrite deleted files" is best effort and does nothing useful on SSDs or
  copy-on-write filesystems; the sealed format is what makes delete meaningful.
