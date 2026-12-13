# 0072 — an accommodation for the prover that the prover could not see

## Decision

**A change made to satisfy the verification toolchain is a change, and it gets
reviewed as one.** It does not inherit the assurance of the proof it was made
for. Where such a change alters control flow, the reviewer's question is what
the new shape does on inputs the old one rejected early — because that is the
class of behaviour the proofs are structurally unable to observe.

Written because the first instance has now happened, on 2026-08-04, and it was
found by a fuzzer rather than by review.

## What happened

`tacenta-erasure`, `tacenta-ratchet`, and `tacenta-spqr` each decode a
count-prefixed collection. Written the obvious way, each loop returns early when
an entry cannot be read:

```rust
for _ in 0..count {
    let Some(entry) = decode_entry(bytes, pos) else {
        return Err(DecodeError::Malformed);
    };
    // ...
}
```

Aeneas refused it: *"Early returns inside of loops are not supported yet."* The
shape that translated instead removes the early exit and accumulates a flag:

```rust
for _ in 0..count {
    match decode_entry(bytes, pos) {
        Some(entry) => { /* ... */ }
        None => { ok = false; }
    }
}
if !ok { return Err(DecodeError::Malformed); }
```

Every iteration stays bounds-checked, so nothing panics, and the accepted inputs
are identical. **What changed is how long a rejected input takes.** `count` is
four attacker-chosen bytes. An eight-byte input declaring 4,230,545,408 chunks
now runs the loop 4,230,545,408 times to reach a conclusion it could have
reached on the first iteration.

The bytes were `00 01 01 fc 27 00 00 08`. libFuzzer produced them within
seconds of the fuzz targets existing at all, and reported them as a slow unit.

## Why nothing caught it

Four things were looking at this code, and each was looking somewhere else.

- **T1 (panic-freedom) held throughout, and still holds.** It is a statement
  about what the function *cannot do*, not about what it costs. A function that
  runs for an hour and returns `Err` satisfies it exactly as well as one that
  returns immediately. This is not a gap in the proof; it is the proof's scope,
  and the scope was correctly stated the whole time.
- **T3 (refinement) held too**, for the same reason: the model says which inputs
  are accepted and what they decode to, and the answer did not change.
- **The property tests covered the decoder.** proptest generates from a declared
  shape, and nothing in the shape pushed a length field toward `u32::MAX`. It
  would not have noticed the duration if it had.
- **Review saw the diff.** The commit message recorded the Aeneas constraint and
  the workaround, correctly, and the reviewer — the same person — read it as a
  translation detail rather than as a control-flow change on attacker input.

The last one is the interesting failure, and it is why this record exists rather
than a code comment. The change was *labelled* as being for the prover, and that
label is what made it read as safe.

## The general shape

Verification tooling has a subset it accepts. When code must be rewritten to
enter that subset, the rewrite is driven by what the tool can translate, not by
what the code should do. Those two agree most of the time, and the times they do
not are exactly the times nobody is looking, because the change is filed under
"toolchain" rather than under "behaviour".

The asymmetry that makes this dangerous: **the proofs cannot see the property
that was lost.** Termination-in-reasonable-time is not what T1 or T3 says, so a
green proof after such a rewrite is not evidence the rewrite was harmless. It is
evidence about a different question.

More of these are coming. `docs/aeneas-findings.md` already lists six other
constraints the translation imposes — no `?` operator, opaque iterator adapters,
`get_mut` write-back — and each one that forces a rewrite is another instance of
this class.

## What this changes

1. **A commit that rewrites code to satisfy Charon or Aeneas says so in its
   message and says what the rewrite costs**, in the same way a commit that
   changes an algorithm's complexity would. "Aeneas rejected the obvious form"
   is the beginning of the justification, not the end of it.
2. **Coverage-guided fuzzing covers every decoder and state machine.** Built the
   same day (`tacenta-core/fuzz/`, five targets, gate 5 of the verified-core gates) and
   running per push as a regression gate plus nightly as a search. This is the
   instrument that found the defect and it is the one that will find the next
   one, because it measures the thing the proofs do not.
3. **`docs/aeneas-findings.md` F7 carries the consequence**, not only the
   constraint. A findings log that records "Aeneas refuses this shape" without
   recording "and the shape that replaced it did *this*" teaches the next person
   the workaround and not the risk.

## What this does not change

**Not an argument against the verification.** The proofs are worth what they
claim and the claim was accurate. Nor is it an argument for fighting the
translation: the rewrite was the right response to the constraint, and the fix
was four one-line bounds checks, not a redesign.

It is an argument against one specific inference — that a change made for the
prover is a change the prover has checked. It has not, and it cannot.

## The fix, for the record

Each of the four sites now bounds the count against the buffer before the loop:

```rust
if count > bytes.len() / STRIDE {
    return Err(DecodeError::Malformed);
}
```

This rejects nothing that was previously accepted — the exact `pos ==
bytes.len()` check at the end already required the count to account for the
buffer — so it is behaviour-preserving on the accept set and merely prompt on
the reject set.

It divides the whole buffer rather than what remains after `pos`, which is the
looser of the two available bounds. That is deliberate: `bytes.len() - pos`
would introduce a subtraction inside a T1-proved function, and a new panic site
in the verified zone is a worse trade than a bound that admits a few impossible
counts one iteration longer.

Three regression tests pin it, including the original eight bytes by value, so
whoever changes these decoders next has the input rather than a description of
it.
