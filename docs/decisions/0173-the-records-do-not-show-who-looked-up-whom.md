# 0173: The records do not show who looked up whom

Status: accepted, 2026-12-18. Built. Narrows R13 of
decision 0162.

## The question

To reach a friend, a client asks
the directory three things, and each request names the person asking and
proves it with a signature:

- **a device's keys** (`LookupAs`), before the first message to each of a
  friend's devices, and when a session must be made again;
- **the devices a friend's list names** (`FetchDevices`), before a send;
- **a friend's list** (`FetchList`), when a message says there is a newer
  list and it did not come with the message, and now and then while a
  friend's computer has lapsed.

So a running server learns "Alice is about to talk to Bob" from these
requests alone, even for messages whose sender decision 0171 seals in the
records.

The asker is named on purpose. It is how the directory answers only inside
the asker's tenant, so a tenant's users cannot be found from another, and
how it limits lookups per person (decision 0160), so nobody can list who
exists or drain someone's one-time keys. Both protect the people this
part is for.

## Decision

Keep the requests as they are, and make the claim about the records, as
decisions 0171 and 0172 do:

1. **The claim:** "Tacenta's records don't show who looked up whom." The
   journal and every snapshot written while someone looks a person up
   name the asker no more than before. Taking one of the person's
   one-time keys is journaled with that person's device only. The lookup
   limit is kept in memory and in no snapshot. The directory keeps no
   time of any lookup.
2. **A test holds it** (below), with a control and two planted faults.
3. **Not done: lookups without a name.** A client could ask over a second
   connection that is not signed in, proving it may ask with something
   only a friend has. Rejected for now: the request would come from the
   same network address as the asker's signed-in connection, at the same
   moment, so a server that wants the pair matches the two; the
   per-person limit would become per address, weaker against draining
   keys; and it adds a request to every head. It is worth its cost only
   together with hiding the network address (a network like Tor), which
   decision 0172 left out. If that changes, this is the next step.

Call-check messages and link messages travel through the relay like any
message, so decision 0171 already keeps their sender out of the records
for a device with a records key.

## How it looks to a person

Nothing changes.

## Threat model

R13 of decision 0162 now reads: a live server sees each lookup and who
made it, each list a phone publishes and when, and who checks whom on a
call as it happens. Its records keep no lookup's asker, and (decision
0171) no call check's sender for a device with a records key. What stays:

- **A live server** sees every lookup with its asker, as it happens, and
  so can learn who is about to talk to whom. So can anything that records
  the server's memory or its traffic.
- **The journal** records, until the next snapshot (five minutes as
  deployed), that one of a person's one-time keys was taken, in order
  with the other requests; next to a message sealed for that person, the
  order can suggest who took it.
- **Lists.** Anyone in the tenant who knows a person's account id (from
  checking them once, or seeing their code) can fetch their list and so
  follow its changes while the account exists, as before.
- **Older clients.** Clients from v1.12 and older look up with a plain
  `Lookup` that names no asker; its limit counts per network address, in
  memory. Nothing about them is kept either.

## Tests

`crates/tacenta-server/tests/lookup_records.rs`: Alice looks Bob up three
ways on a server with a data directory; the journal written for her
requests holds neither her handle, her bare username nor her identity key,
and no file under the data directory (subdirectories included) names her
more often than before. A journal record is written (Bob's
one-time key taken), so the search has something to read. The control has
Alice send Bob a message instead, to a device with no records key: the
same search finds her in the journal and in the relay snapshot. Two
planted faults, each run once and reverted: writing the asker down as a
witness on a list fetch fails the journal check, and with the journal
checks off it fails the snapshot check (`directory.snapshot`, 4 mentions
before, 5 after). The accounts store is not touched by lookups, so the
PostgreSQL store is not part of this test. What it cannot see, and rests
on reading the code (file and line in the read of 18 December): the asker
kept in another form (a hash, a device number alone), process logs, and
anything outside the data directory.
