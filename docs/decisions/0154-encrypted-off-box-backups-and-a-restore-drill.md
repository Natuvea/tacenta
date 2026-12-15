# 0154: Encrypted off-box backups, and a restore drill that runs

Status: accepted, 2026-12-12. The S3 upload waits for the bucket.

## Context

A server holds three things a user would lose with it: the directory (every
user's identity key and prekeys), the relay's queues (messages accepted and
not yet fetched) and the accounts database. Until now nothing copied any of
them off the box. The deploy README advised a nightly `pg_dump` that was not
set up, and the data directory had no backup at all. Losing the box would
have lost every queued message, every registration and every account.

## Options

- **A. Provider snapshots of the whole disk.** Daily at best, a running
  system's disk image, readable by anyone with the provider account.
- **B. A backup job on the host: consistent copies, encrypted to keys that
  are not on the box, shipped off it.** Chosen.
- **C. A second server, replicated synchronously.** Zero loss on a box loss,
  but twice the cost and the operations. Not while the client can close the
  same gap (below).
- **Encryption inside the server process (the `age` crate)** was weighed
  against the `age` command-line tool run by a separate job. Owner's
  decision, 12 Dec 2026: the separate job. A backup failure cannot take
  delivery down, a server crash does not stop backups, and the server gains
  no dependency.

## Decision

1. **A backup script** (in the private deployment), run by `tacenta-backup.timer`
   every fifteen minutes, writes one archive holding the data directory and a
   `pg_dump` of the accounts database.
2. **The copy restores.** Snapshot files are replaced by rename, so each is
   copied whole. With the journal, the copied snapshot and segments must fit
   (a segment begins at or before the snapshot's next record). A snapshot
   taken mid-copy is detected and the copy repeated. On restore, the server's
   replay refuses a journal with records missing, so a copy that does not fit
   cannot start quietly short.
3. **Encrypted before it is written, to public keys only.** `age -R`, with
   the recipients file holding public keys. The script refuses a private key
   there. The private key is generated and kept offline by the owner, in two
   copies, and is never on the box, in CI or in the repository. An archive
   reads as nothing without it, and `age` authenticates it, so an altered
   archive does not restore.
4. **Off the box.** A local directory until the owner's S3-compatible
   bucket exists. Then the box gets credentials that can write and nothing
   else, the bucket keeps versions under object lock for the retention
   period, and it sits with another provider or region than the box.
5. **A restore drill that runs**, a script in the private deployment, and is the
   evidence for this record. It runs on loopback with Docker:
   - server A on PostgreSQL A: users queue mail, a backup is taken, more is
     sent;
   - then the server, its data and its database are destroyed;
   - the archive is restored with the private key onto a new server and
     database;
   - it checks that mail queued before the backup arrives exactly once and
     in order, that users carry on, and that the tenant's key, the passwords
     and sign-up work;
   - controls: a wrong key, an altered archive and a private key given as
     the recipient are refused.

## What it claims, and what it does not

- **Claimed:** a box loss loses at most what was accepted since the last
  backup that left the box. On the drill machine the restore was back in
  service four seconds after the loss.
- **First run (12 Dec 2026, a Linux test machine):** pass, both with snapshots every second
  and with no snapshot after start (the queue came back from the journal
  alone). With the data left out of the backup, the drill fails at the
  queued messages.
- **Not claimed:** zero loss. Messages accepted after the last backup are
  gone, and the drill shows it (its "sent after the backup" message is
  lost). Closing that gap is the client's job in the exactly-once work: a
  sender keeps each message until the recipient confirms it end to end, and
  sends it again after a restore.
- **Servers without the journal** (v1.12 and older) hold only snapshots
  written every `TACENTA_SNAPSHOT_SECS`, so a backup there lags by up to that
  as well.
- The copy-race retry is reasoned, and backstopped by the replay check. No
  test provokes it.
