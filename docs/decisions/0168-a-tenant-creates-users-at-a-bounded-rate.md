# 0168: A tenant creates users at a bounded rate

Status: accepted, 2026-12-14.

## The gap

Anyone holding a tenant's API key can create users in that tenant, and the
key is not a secret: a tenant's app carries it, so everyone who installs the
app has it. Sign-in is throttled (decision 0042) and tenant signup is
throttled per address at the gateway, but nothing bounded how many users a
script with the key could create. Each is a new handle in the directory and a
new account that can message the tenant's other users.

The account service cannot key a limit on the caller's address: native apps
reach it directly, and behind a proxy it sees the proxy's address. So the
limit is on the tenant.

## Decision

1. A tenant may create at most `USER_SIGNUPS_PER_TENANT_HOUR` users (200) in
   any hour. Past that, a user signup is refused with the account protocol's
   `RateLimited`, which every head already reports as its "rate limited"
   error, so apps say "try again later" and nothing changes in any API.
2. Only signups that created an account count. A taken name, a short password
   or a refused signup uses up nothing, so a run of mistakes cannot lock a
   tenant's real users out.
3. The operator sets another cap with `TACENTA_USER_SIGNUPS_PER_TENANT_HOUR`
   (zero refuses every user signup). It applies to every tenant on the server.
4. The PostgreSQL store counts the tenant's rows in `users` created in the
   last hour, under a per-tenant lock held until the insert commits, so every
   server process sharing the database sees one count, a restart does not
   reset it, and signups at the same moment cannot all see room. The built-in
   store counts in memory, as its sign-in throttle does.

## Threat model

- **Bounded, not stopped.** A script with the key still creates up to 200
  users an hour in a tenant, 4,800 a day. The cap turns a mass of accounts
  into a slow trickle a tenant can notice; it does not prove who is signing
  up. Proof of a person (an invite, a verified phone) is separate work.
- **A tenant's new users can be held off for as long as a script runs.** A
  script can use up each hour's allowance as it frees, and the tenant's real
  new users are refused for as long as it keeps going, not only for an hour.
  Existing users are untouched: sign-in and messaging do not count. The
  operator can raise the cap for the server; rotating the tenant's key helps
  only until the script reads the new one from the app. This is the trade
  the cap makes: new users can be held off instead of fake ones being
  unbounded. Keeping room for real users needs proof of a person (above).
- **No property rests on the server's honesty.** The cap is the server
  limiting itself; a dishonest server could create accounts anyway, which
  clients already do not trust (an account is only a handle until a person
  checks its keys).

## Review

A fresh read of the first version found the PostgreSQL store hashed the
password while holding the tenant's lock and a pool connection, so a burst of
signups for one tenant could hold the pool; the hash is now made before the
lock is taken, after an unlocked first count refuses a tenant already past
its cap. It found the two stores refused a taken name past the cap
differently; both now answer rate limited. And this section had called the
hold-off an hour's delay.

## What is left

- One cap for every tenant. A tenant onboarding more than 200 people in an
  hour needs the operator to raise it for the whole server. A cap per tenant
  needs somewhere for a tenant to set it (a tenant console) and comes with
  that.
- When users can be deleted, a deleted user drops out of the count, so the
  allowance comes back. The deletion work must count deletions too, or keep
  the creation time.
- The built-in store forgets the count on restart. Production runs the
  PostgreSQL store.

## Evidence

- `tacenta-accounts/tests/user_signup_cap.rs`: the cap, the hour ending
  exactly an hour after the first signup, refusals not counting, one tenant
  not holding back another, a zero cap.
- `tacenta-accounts/tests/pg.rs`,
  `the_user_signup_cap_holds_under_concurrent_signups_on_postgres`: ten
  signups at once under a cap of three create exactly three; another tenant
  is not held back; users older than an hour no longer count. Run against a
  real PostgreSQL 16.
- `tacenta-client/tests/user_signup_cap.rs`: a server configured with a cap
  answers `RateLimited` on the wire, and a client reports
  `ErrorKind::RateLimited`.
- Ten negative controls (the cap off by one, the hour a second late,
  signups not recorded, one count for all tenants, refusals counted, no lock,
  a two-hour window on PostgreSQL, PostgreSQL off by one, the wire answering
  "unknown tenant", the setting not applied) were each caught, with the
  unmutated tests passing.
