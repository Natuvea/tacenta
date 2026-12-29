# 0172: The records keep times coarsely, and say what timing is left

Status: accepted, 2026-12-18. Built. Amends decisions
0017 (push tokens), 0043 (session expiry), 0162 (a list's date) and 0168
(the sign-up cap's count).

## The gap

Decision 0171 took the
sender out of what the server keeps; the claim stays "Tacenta's records
don't show who sent a message". But the records still kept times to the
second or the minute:

- the push store kept when each phone last gave its token, which it gives
  at every connection, so the server's data said when each phone was last
  online (the push store is not in backups);
- a computer's sign-in session kept its expiry, which is the sign-in time
  plus 24 hours, and in PostgreSQL also its creation time;
- PostgreSQL kept when each user was made, to the second;
- every device list carries a date, kept by the directory and seen by
  every contact, so it said to the minute when someone added, kept or
  removed a computer, moved to a new phone or made a new words card.

A live server sees every connection as it happens, and so can match a
send to a receive by time; so can anyone watching the network. Hiding that
would need delays or cover traffic against the server, which cannot help
while the server sees who is signed in on each connection, or a network
like Tor, which was not chosen. So this decision keeps fewer
and coarser times in the records, and states the rest plainly.

## Decision

1. **Push tokens: the day.** The push snapshot keeps the day a token was
   last given, not the second. In memory the time stays exact; a restored
   token can lapse up to a day before its 60 days, and the phone gives it
   again at its next connection.
2. **Sessions: the hour.** A session expires at least 24 hours after
   sign-in, rounded up to the hour, so it lasts up to an hour longer and
   its expiry says the hour of sign-in, not the second. PostgreSQL no
   longer keeps a session's creation time, which nothing read.
3. **Users in PostgreSQL: the hour.** A user's creation is kept to the
   hour. The hourly sign-up cap (decision 0168) needs exact times for the
   last hour, so PostgreSQL keeps them in their own table, `user_signups`:
   the tenant and the time, with no name column. Rows past the hour are
   deleted in the background after each successful sign-up on the server
   (of any tenant; the reply does not wait for it, and one runs at a time)
   and by the server's periodic sweep (with snapshots on, every five
   minutes as deployed); with neither, they stay until one runs. The cap counts that table, the same sliding hour
   the in-memory store counts in memory. Backups leave the table's rows
   out (`--exclude-table-data`), so a restored server's cap starts empty.
   Migration 0006 fills the table from the last hour's users, then rounds
   the times already stored.
4. **Device lists: the day.** A device dates its lists to the start of
   the day, by its clock. The lapse (14 days), the computer's own warning
   and sign-out before it, and the "Stay signed in?" question (7 days)
   count from that date, so they can come up to a day sooner. A list is
   never dated before the one it follows, except the first list after a
   recovery, which starts the account's lists again.
5. **Kept as they are:** a tenant's and an API key's creation time (they
   are an organisation's, not a person's, and a tenant sees its own keys'
   times); a tenant id's time part; the order of records in the journal
   and of messages in each queue (replay needs it).

## How it looks to a person

Nothing changes on screen. A computer's sign-in session may last up to
an hour longer, and the question whether to keep a computer signed in,
and the computer's own warning, may come a day sooner.

## Threat model

What stays, and is stated:

- **A live server sees when each device connects, sends and polls**, and
  so can match a send to a receive. So can anyone who watches the network
  near the server or near both people. A different network for sensitive
  contacts helps a little; a network like Tor helps more; neither is part
  of Tacenta.
- **Apple and Google** see when a phone is woken (decision 0017, as
  amended by 0162).
- **The journal's order.** Until the next snapshot (five minutes as
  deployed) the journal holds requests in order, so a message to Bob
  followed by Bob's receipt or reply to Alice can link them. Backups do
  not hold the journal (decision 0171).
- **Hours and days are still times.** Someone who reads the records
  learns the hour a person last signed in on a computer, the day a phone
  last connected and the day a list changed. Contacts see the day too.
- **What the live database still says.** PostgreSQL numbers every row
  version by the transaction that wrote it, and those numbers rise with
  time. Tenants' and keys' times are still exact, so someone holding the
  live database (a breach, a compelled operator) can place a user's or a
  session's row between them, often far finer than the hour. For the last
  hour `user_signups` holds the exact time, written in the same
  transaction as the user, so the two rows can be joined by that
  transaction number: in the live database a sign-up's name and exact
  time are linked until the row is pruned (the hour, and up to the next
  prune after it), and through a deleted row's old version until
  PostgreSQL reuses the space. A dump lists users and sessions in about
  the order they were written, so a backup shows who signed up before
  whom within each hour, for as long as it is kept. Rounding by migration leaves the old row
  versions, with exact times, on disk and in the write-ahead log until
  PostgreSQL reuses the space. Backups taken before this change hold the
  exact times until they age out (14 days, `BACKUP_KEEP_DAYS`). The claim
  is about the times the records keep as values, not about what the
  storage engine's bookkeeping reveals to someone who holds the database.
- **Logs.** PostgreSQL's own log records a refused sign-up (a taken name
  or tenant email) with the name and the time to the millisecond; Caddy's
  access log keeps the time of each connection (with no address, decision
  0171's check). The host's own logs and file times are the host's,
  outside these services.

## Rolling out

Migration 0006 runs in one transaction and rewrites every user and
session row, so sign-ins wait for it, briefly for a small database; the
tables carry dead rows until vacuumed. Once it has run, a server of an
earlier release does not start on that database: going back means
restoring a backup from before the upgrade, as for any migration. A fix
to 0006 after it has run anywhere must be a new migration.

## Tests

`crates/tacenta-server/src/push.rs`: a token given at a time within a day
is kept as the day, and restored as it. `crates/tacenta-accounts/tests/session_expiry.rs`:
two sign-ins in the same hour store the same expiry; a session is valid
for at least 24 hours and until the hour after. `crates/tacenta-accounts/tests/pg.rs`
(PostgreSQL): a user's creation and a session's expiry are on the hour, a
session lasts a day and less than an hour more, sessions keep no creation
column and sign-ups no name column, a sign-up's time is exact, one 59
minutes ago counts towards the
cap and one 61 minutes ago does not, and rows past the hour go at the next
sign-up of any tenant. These run only with `TACENTA_TEST_DATABASE_URL`
set (CI's postgres-integration job); without it they skip and report a
pass. Migration 0006 over rows with odd seconds was run by hand against
PostgreSQL 16, not by a test.
`crates/tacenta-client/tests/sign_up_and_scan.rs`: a list signed at
mid-day carries the start of the day. Each test fails on the tree before
this change.
