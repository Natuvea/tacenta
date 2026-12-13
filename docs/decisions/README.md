# Decision records

One file per non-obvious call — anything a future reader might naively
flip. The bar is one screenful, four sections:

- **Decision** — what was chosen, in one or two sentences.
- **Considered** — the alternatives that were actually on the table.
- **Why** — the reasoning that settled it.
- **What would reopen this** — the observable conditions under which the
  decision should be revisited.

## The five questions

Any record that touches tacenta-core answers these, in the record, before the
**Why**. They come from the mission at the top of that repository's README, and
they exist because a rule this project writes down and does not check is a rule
it has broken four times.

1. **Does this keep the trusted core small?**
2. **Is the behaviour owned by a written specification?**
3. **Can the security claim be reproduced?**
4. **Does it preserve wire compatibility with a named profile?**
5. **Is this protocol functionality, or product coupling trying to enter the
   core?**

A clean answer is not a yes. "No, and here is the boundary that contains it" is
a clean answer; "not applicable" usually is not, and is worth a second look
before it is written.

The fifth question is the one that will be answered wrongly, because product
coupling never arrives announcing itself. It arrives as a convenience: a field
the client happens to need, a type re-exported to save a conversion. The
worked instance is the libsignal type re-exports, which entered
exactly that way and was closed on 2026-08-04.

What closing it taught is worth more than the example. The re-exports were the
visible half; the other half was that `Party` carried a second, *inherent* copy
of the provider seam's methods, taking and returning libsignal's types. Rust
resolves inherent methods before trait ones, so every call site was reaching
the coupled version — the seam existed, was implemented, was passing its
conformance suite, and was being routed around. **A seam that nothing is forced
through is a seam that things go around**, and no amount of counting references
finds that: the compiler has to be the thing enforcing it before the count
means anything.

Numbered in order of arrival (`0001-…`, `0002-…`). Add records as
decisions surface; never backfill speculatively. Numbers missing from this
public tree are records kept private (internal planning, compliance and review
material); the sequence is otherwise unchanged.

Records 0091 to 0149 are the group and durable-operation work published in the
public repository. The records written here as 0091 to 0100 were renumbered
0150 to 0159 so that no number names two records; every citation, the
release notes included, uses the new numbers.
