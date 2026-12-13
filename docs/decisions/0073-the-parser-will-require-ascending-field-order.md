# 0073 — the parser will require ascending field order

## Decision

**`tacenta-core/protobuf` will refuse a message whose fields do not arrive in
strictly ascending field-number order.** Today it accepts any order, which is
what makes decision 0061's contract item 6 — canonical emission — *false* for
this layer rather than merely unproved.

This is a decision about what the product accepts. It is recorded before it is
made, because the backlog item correctly identified that the alternative
readings are not a proof engineer's call.

## Why it is false today, and why that matters

The round-trip theorems this repository already has run encode-then-decode.
They constrain the encoder and say nothing about which byte strings the decoder
accepts. The property with content runs the other way:

> every accepted byte string is the encoding of what it decodes to

That is what makes an authenticator over exact bytes mean anything. Without it,
two distinct byte strings can decode to the same value, so a signature over one
does not pin the other, and "the bytes were authenticated" stops implying "the
message was".

`parse_ratchet_body` accepts fields in any order. It does so deliberately —
`encode_ratchet_body`'s own comment cites the research record — while the
encoder emits ascending. So a reordered input that the parser accepts re-encodes
to *different* bytes, and the property is false by construction. No amount of
proof effort fixes that; the format has to change.

`varint_canonical` already proves the corresponding property one level down, at
the primitive. The gap is at the message level.

## Why ascending, and why now

Accepting any order was never a preference. It was a **compatibility
concession**: a peer might spell a message in an order we did not choose, and
refusing it would break interoperability we were trying to obtain.

**A later decision removed that constraint.** With the message layer off the
release bar there is no peer whose spelling the product must accept, so the
concession costs nothing to withdraw. Ascending order is what our own encoder
already emits, so nothing this product produces is affected.

This is the same shape as decision 0072's defect class, seen from the other
side: an accommodation made for a reason that has since expired, still being
paid for. The difference is that this one is being noticed while the ledger
still says the property is open, rather than after something claimed it closed.

## What it does not do

**It does not make the theorem true by itself.** It makes it *provable*. The
proof is separate work and the ledger must not move until it lands.

**It is not a claim about interoperability.** Requiring ascending order narrows
what the product accepts. If message-layer interoperability is ever revived, a
peer emitting descending order would be refused, and this decision would be the
thing to revisit — which is why it is written down rather than absorbed into a
commit.

## Cost, stated plainly

`tacenta-core/protobuf` is **inside the verified zone**. Changing it re-runs the
Charon/Aeneas translation and re-opens every T1 and T3 theorem about it,
including `parse_ratchet_body_loop_refines`, `parse_prekey_body_refines` and
`oneEnvelopeField_refines`, along with the Lean model those refine against. The
parser change itself is small — carry the last field number and refuse a
non-increasing one — and the proof work around it is not.

The pinned Aeneas release is linux-x86_64 only, so the translation cannot be
built on the machine most of this work happens on. That is the same structural
gap that let the verification gate stand red for eleven pushes on 2026-08-02,
and the guards added afterwards — drift detection, the regenerated translation
as a downloadable artifact, and a local gate that refuses to report health while
the verification workflow is standing red — are what make this a tractable change rather than
a blind one.

**This record is the decision. The implementation is not part of it** and should
land as its own change, with the translation regenerated and both tiers rebuilt
before `CLAIMS.md` moves.

## Status

Decided. The backlog item's blocking question is answered; the item becomes proof work
with a settled premise.
