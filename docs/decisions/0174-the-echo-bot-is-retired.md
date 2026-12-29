# 0174: The echo bot is retired

Status: accepted, 2026-12-18. Supersedes decision 0032.

## Why

The echo bot (`tacenta-echo`) signed in with a password and had no phone.
From the switch-over (decision 0162) every account starts on a phone, and a
phone sends only to people it has checked; a check needs the other side's
signed list, which only a phone account has. So no phone could check the bot,
and the quickstart's "say hello to the echo bot" could not work.

Keeping it would mean running it as the computer of a phone account the
operator holds, which people check once. That is a phone kept in a drawer,
renewed every 14 days, and everyone who checks it trusts whoever holds it.
The reference apps and the CLI (`tacenta try` and `tacenta chat`, a computer
of the user's own phone) are the way to try Tacenta instead.

## Decision

- The crate, its build in the image and the deploy workflow, and the compose
  service are removed.
- A server that still runs it stops it.
- The website's quickstart no longer mentions it (changed with the
  switch-over).
- `tacenta try` in test builds (`--features test-accounts`) still starts its
  own throwaway echo user for the conformance run; that is not this bot.

If a "talk to something" demo is wanted later, it is the computer of an
operator's phone account, decided then.
