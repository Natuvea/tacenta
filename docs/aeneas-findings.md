# Aeneas/Charon findings log

Running log of everything we hit while verifying this repository with
the Charon/Aeneas toolchain (pins in decision record 0006), kept for
two purposes: upstream reports and contributions to
`AeneasVerif/aeneas`, and institutional memory for our own proofs.
Statuses: **to-report**, **reported** (with link), **fixed upstream**,
**local-workaround-only** (not upstream's problem).

Filing issues or pull requests upstream is a deliberate, human-approved
step — nothing here is posted automatically.

## Translation bugs and hard limits

### F1 — internal error on `Some(&c)` pattern over `Option<&usize>` — to-report

`nightly-2026.07.22`. Matching a copyable value out of a borrowing
`get`:

```rust
let cursor = match self.cursors.get(d) {
    Some(&c) => c,
    None => self.log.len(),
};
```

fails with `Internal error, please file an issue` (Compiler source:
`interp/Interp.ml`, line 609), and the function body is dropped from
the translation. Workaround: bounds-check then index
(`if d < len { v[d] } else { ... }`).

### F2 — "no bottoms in the value" on borrow-returning fallbacks — to-report (as question)

`self.log.get(self.cursor..).unwrap_or(&[])` (returning a borrow with
a const-promoted empty-slice fallback) fails borrow-shape translation
with `There should be no bottoms in the value`. Possibly inherent to
the borrow calculus rather than a bug; worth asking. Workaround:
invariant-backed direct indexing (`&self.log[self.cursor..]`), which
also turned an implicit can't-panic argument into a provable one.

### F3 — the `?` operator produces opaque axioms — known limit, policy here

`?` desugars through the `Try` trait, which the translation emits as
axioms (`branch`, `from_residual`, `Result::ok`), ending any proof
that crosses them. Upstream suggests `-split-files` plus hand-written
definitions; we instead ban `?` in the verified zone (`let`-`else`
everywhere — decision record 0007). If Aeneas gains native `Try`
support, both workarounds retire.

### F4 — iterator adapters are opaque — known limit

`Iterator::fold` (and `Option::copied`) translate as axioms. Our
`delivered` was rewritten from `iter().fold(..)` to a manual `while`
loop, which translates to the `loop` combinator and was proven via
`loop.spec_decr_nat`. Fine as a policy, but it means the verified zone
must avoid iterator style entirely.

### F5 — `get_mut` write-back is very hard to reason about; `index`/`index_mut` is not — local-workaround-only (resolved)

`&mut`-through-a-slice with a conditional write is the one operation in
this repo we could not yet prove. `User::ack` does:

```rust
if let Some(cursor) = self.cursors.get_mut(d) { if *cursor < n && ... { *cursor = n; ... } }
```

which Charon translates (correctly) to the deref-mut / get-mut
*write-back closure* form:

```lean
let (s, deref_mut_back) := alloc.vec.Vec.deref_mut self.cursors
let (o, get_mut_back) := core.slice.Slice.get_mut ... s d
match o with | none => ... deref_mut_back (get_mut_back none) ...
            | some cursor => if ... then ... deref_mut_back (get_mut_back (some n)) ...
```

The blocker is not the logic but getting the goal into a workable
shape, and it is a *compound* of the traps below rather than one bug:

- The `let (s, back) := (⟨v.val, _⟩, fun s => ⟨s.val, _⟩)` tuple-lets do
  not reduce: `simp`/`dsimp` refuse with the instances-transparency
  error (F-trap "instance-transparency poison"), because `s`'s type
  `Slice`/`Vec` unfolds to a `Subtype` and the checker rejects the
  partially-reduced motive. Destructuring the state to `mk`-form first
  does not help — the write-back closures reintroduce the coercions.
- A `by rfl` reduction lemma (stating `ack ⟨log,cur⟩ d n = <clean
  match>`) also fails: at default transparency `ack` does not unfold to
  the reduced form (the generated def is not `@[reducible]`, and the
  `deref_mut`/`get_mut` composition does not β/ι-reduce through the
  closure pair without the transparency the kernel-level `rfl` still
  won't grant here).

**Resolved by refactor.** Rewriting `ack` from the `get_mut`
write-back idiom to a bounds-checked read (`self.cursors[d]`, `Index`)
plus an indexed assignment (`self.cursors[d] = n`, `IndexMut`) made it
translate through `Vec::index`/`Vec::index_mut`, which *do* have specs
(`Vec.index_usize_spec`, `Vec.index_mut_usize_spec`) plus the
instance-to-function bridge lemmas `Vec.index_slice_index` /
`Vec.index_mut_slice_index`. `user_ack_refines` now goes through
cleanly, classical-trio axioms only. The whole user machine is proven.

Two takeaways worth relaying upstream: (1) `Vec::get_mut`-then-write is
the one common mutation idiom lacking a spec — worth adding, since not
every mutation can be phrased as indexed assignment; (2) the two bridge
lemmas (`Vec.index_slice_index` et al.) are the load-bearing trick for
proving anything about instance-dispatched indexing, and deserve to be
findable (a doc pointer or a `@[step]`-visible name).

### F6 — slice-reborrow parse loops translate cleanly — positive finding

A parse loop that consumes a shrinking slice by reassigning the borrow:

```rust
let mut buf = bytes;
while !buf.is_empty() {
    let Some((e, rest)) = decode_one(buf) else { return None; };
    out.push(e);
    buf = rest;   // reborrow: buf now points into the tail
}
```

translates without complaint (`nightly-2026.07.22`) into the `loop`
combinator with `(out, buf)` as the carried state — no borrow-shape
error, no dropped body, generated Lean builds. This is the good-news
counterpart to F5: *reading* through a reborrowed slice in a loop is
fine; only *mutable* write-back (`get_mut`) was the problem. Contrast
with F2, where a borrow-returning `unwrap_or(&[])` fallback failed —
the difference is the reborrow flows linearly through the loop state
rather than branching into a promoted constant.

Refinement status: **done.** `decode_one` (the loop body's core) is
refinement-proven (`decode_one.spec`, same shape and axiom set as
`decode.spec`), and so are both enclosing loops --
`Verification/StreamRefinement.lean`'s `decode_stream.spec` and
`encode_stream.spec`, each via `Std.loop.spec_decr_nat`. The whole wire
codec, single envelope and stream, encode and decode, is refined.

This paragraph described the loops as unproven until 2026-08-04, and the
commit that proved `encode_stream` is the same commit that last edited
this file without updating the sentence. The recipe below is what was
actually used, kept as the record rather than the plan:

- `loop.spec_decr_nat`, as for `user_delivered_refines`.
- Measure: `buf.length` (decode) / `env.length - i` (encode). The
  decode measure decreases because `decode_one` refines `decodeOne`
  and the spec's `decodeOne_consumes` gives `rest.length < buf.length`;
  `absBytes` preserves length, so it transfers to the Rust slice.
- Invariant must **carry the answer-from-here** — the new bit versus
  `delivered`, whose invariant only tracked a fold value. For decode:
  `inv (out, buf) := Option.map (·.val.map absEnvelope) (result) =
  Option.map (absList out.val ++ ·) (decodeStream (absBytes buf.val))`,
  constant across iterations; the `done` case collapses it via
  `decodeStream [] = some []`. Encode is the mirror image with
  `encodeStream`, and additionally needs the per-envelope
  address-space bound (`payload.len + 7 ≤ usize::MAX`) that `encode.spec`
  carries — so its statement takes an all-envelopes-bounded hypothesis.

Recorded because the "invariant carries the answer" pattern for refining
a Rust loop against a *recursive spec function* is the reusable
technique, and worth proposing to upstream as a documented recipe — most
Aeneas loop examples match against a tail-recursive measure, not a
separately-specified recursive oracle.

### F7 — some early returns inside loops are refused, and the axis is not pinned down

Translating tacenta-core's `tacenta-ratchet` on 2026-08-03, Aeneas refused
a decoder with:

> Early returns inside of loops are not supported yet

The refused shape, in `State::from_bytes`:

```rust
for _ in 0..skipped_count {
    let Some(entry) = decode_skipped_entry(bytes, pos) else {
        return Err(DecodeError::Malformed);
    };
    skipped.push(entry);
    pos += SkippedKey::ENCODED_LEN;
}
```

An earlier `while i < skipped_count` version with *two* early returns was
refused the same way. Removing the early exit entirely fixed it:
accumulate `ok = false`, let the loop run to completion (every call stays
bounds-checked, so nothing panics), and report once afterwards. That is
the same shape as F4's manual-`while` rewrite and F6's
invariant-carries-the-answer, and the three together are the loop
methodology this project keeps rediscovering.

**Do not read this as "Aeneas refuses early returns in loops."** F6 above
is a counter-example in this repository: `decode_stream` returns `None`
from inside a `while`, translates, and is refinement-proven. Both were
built against `nightly-2026.07.22`. Candidate distinguishing axes, none
of them confirmed: the `for`-over-range desugaring versus a plain
`while`; `Result` versus `Option` as the early-exit type; whether the
loop carries a mutable index alongside the accumulator rather than a
reborrowed slice. **Pinning this down is worth an afternoon** — the
workaround is cheap, but not knowing the rule means guessing at every
new decoder.

**And the workaround was not cheap. It shipped a denial of service, in
four places.** Recorded here rather than only in the fix, because the
constraint without the consequence teaches the next person the wrong
half.

Removing the early exit means the loop always runs `count` times, and
`count` is four attacker-chosen bytes. An eight-byte input declaring
4,230,545,408 entries ran the loop 4,230,545,408 times to reach a
conclusion available on the first iteration. Found 2026-08-04 by
libFuzzer, within seconds of `tacenta-core/fuzz/` existing, reported as
a slow unit rather than a crash. Four sites, all four in
Aeneas-translated crates: `tacenta-erasure`'s `Encoder` and `Decoder`,
`tacenta-ratchet`'s skipped store, `tacenta-spqr`'s chains and skipped
counts.

Two things are worth carrying away.

**The proofs could not have caught it, and that is their scope rather
than a gap.** T1 says the function cannot panic; a function that runs
for an hour and returns `Err` satisfies that exactly. T3 says which
inputs are accepted and what they decode to, and that did not change.
Both were green throughout. A green proof after a translation-driven
rewrite is evidence about a different question than the one the rewrite
raises.

**The counter-example above is also corroboration.** `PrekeyStore`'s two
decode loops have the identical count-then-iterate shape and keep their
early returns — and are not in the translated zone. So do
`tacenta-wire`'s `decode_stream` and this repository's other proven
loops. Every site that lost its early exit lost it to Aeneas; no site
outside the translated crates did. That does not pin the rule, but it
does say the rewrite was never adopted anywhere it was not forced.

The fix is a bound before the loop, `count > bytes.len() / STRIDE`,
which is behaviour-preserving on the accept set. Decision 0072 records
the class.

## Missing Std specs (wrote locally; candidates to upstream)

Each of these exists in the Aeneas Std as a definition without a spec
lemma, so we proved our own (see `verification/Verification/*.lean`):

- `alloc.vec.Vec.extend_from_slice` — append spec under the length
  bound (`extend_from_slice_u8.step_spec`; ours is `U8`-typed, an
  upstream version should be generic with a clone-lawfulness
  hypothesis).
- `Vec.index` through the `SliceIndexUsizeSlice` instance — only
  `Vec.index_usize` (the direct function) has a spec; the
  instance-dispatched path the translator actually emits has none
  (`vec_index_usize_spec`).
- Value lemmas for `Array.to_slice`, `core.num.*.to_be_bytes`,
  `Vec.with_capacity`, `Vec.deref` (all `rfl`, but their absence sends
  `scalar_tac` into the weeds on side conditions).
- `List.set_opt` behavior: `set_opt i none = l`,
  `set_opt i (some x) = l.set i x`.
- `BitVec.fromBEBytes`/`toBEBytes` arithmetic characterizations for
  widths 16/32 (`fromBE2_toNat`, `fromBE4_toNat`, `absBytes_u16_be`,
  `absBytes_u32_be`) — upstream has only bit-level (`getElem!`) and
  round-trip lemmas.
- `List.foldr min` facts: fold with lowered base, fold ≤ base
  (`foldr_min_base`, `foldr_min_le_base`).
- `Vec<u8>`'s `PartialEq::eq` — the translated
  `alloc.vec.partial_eq.PartialEqVec.eq` has no spec saying it decides
  byte-list equality, which is the only thing a caller ever wants from
  it. Ours is `vec_eq_u8` (`DirectoryRefinement.lean:94`), and proving it
  needed a second local lemma, `allM_eq_spec`, characterizing
  `List.allM` over a pointwise-correct element comparator. Like
  `extend_from_slice_u8`, ours is `U8`-typed; an upstream version should
  be generic over an element type with a decidable, spec-carrying
  `PartialEq`. This is the load-bearing step in the directory's
  key-comparison refinement — trust-on-first-use is exactly "is the
  presented key the bound one", so without this lemma neither
  `register_core_refines` nor `rotate_core_refines` goes through.

## Proof-engineering traps (documentation-worthy, ours to remember)

- **`bind_ok` vs `bind_tc_ok`**: do-notation elaborates through the
  `Bind` typeclass, so only `bind_tc_ok` fires on generated code;
  `bind_ok` (the raw `Std.bind` form) silently matches nothing. Cost
  us a full debugging session inside `decode`.
- **Instance-transparency poison**: `Vec`/`Slice` are semireducible
  `def`s over `Subtype`; goals mixing the two representations (e.g.
  after partially unfolding a Std definition, or introducing `↑v`
  coercions in lemma statements) make `simp`/`dsimp` refuse with
  "target expression is not type-correct under the `instances`
  transparency level". Containments that work: state helper lemmas in
  ∃-form so only clean variables enter the goal; destructure
  subtype-backed values to `mk`-form at the top of a proof; never
  `simp`-unfold a Std definition inside a large goal.
- **`BitVec.cast` blocks `bv_decide`** (abstracted as an opaque
  variable) and blocks list rewrites under it (dependent motive). Work
  at `toNat` level (`BitVec.toNat_cast`) and use `show` to exploit
  definitional list computation (`[b0, b1].reverse` ≡ `[b1, b0]`).
- **Dependent matches resist `simp`-rewrites of their scrutinee**
  (`match h : e with ...`): rewrite via `split` + per-branch
  reconciliation with the known equation, not via `simp only [heq]`.
- **`decide` cannot cross `@[irreducible]`** (Aeneas marks generated
  globals irreducible): `unfold` first. `decide` also cannot evaluate
  anything `Usize`-dependent (platform-opaque `numBits`): use
  `scalar_tac`.
- **A tuple-`let` from a destructured Rust pair won't iota-reduce**, and
  it silently shadows the outer names. A Rust `let (e, rest) = p;`
  translates to `let (e, rest) := p`; after `obtain ⟨e, rest⟩ := p` the
  body reads `let (e, rest) := (e, rest); …` and neither `dsimp only`,
  `simp only []`, nor destructuring the subtype halves reduces it — the
  `let` rebinds `e`/`rest` to fresh fvars, so a later `rw [push_spec…]`
  can't find `push o e` (it's the *shadowed* `e`). The fix: strip the
  trivial `let` with a defeq `show` of the reduced body and an inferred
  post, `show (do let out1 ← push o e; ok (cont (out1, rest))) ⦃ _ ⦄`.
  This was the one blocker between a 95%-written `decode_stream_loop_spec`
  and a green proof. (Encountered proving the stream decode loop; the
  `⦃ _ ⦄` lets the postcondition unify against the goal so it need not be
  rewritten out.) The same defeq-`show` strips *any* generated match the
  transparency block freezes over a `Vec`/`Slice` motive — it also cracked
  the single-constructor `match (some b) with …` in the encode loop, where
  neither `simp` nor `dsimp` would iota-reduce it. Treat a stuck
  `rw`/`simp` on a generated monadic body as "restate the reduced body
  with `show … ⦃ _ ⦄`" by reflex.
- **Loop capacity side conditions want a running total in the invariant.**
  `Vec.push` / `extend_from_slice` each carry a `length ≤ Usize.max` (or
  `< max`) hypothesis. In an accumulating loop the accumulator grows, so
  the bound must be *carried* and shown preserved, not re-derived per
  step. For decode a simple `out.len + buf.len ≤ max` suffices (each step
  moves bytes from `buf` to `out`); for encode there is no bounding input,
  so an explicit `totalEncodedLen (drop i)` (Σ of `7 + payload` over the
  remaining envelopes) is the invariant term — it bounds every `extend`
  and shrinks by exactly the appended chunk each step. The real call
  starts with an empty accumulator, so the caller's hypothesis reduces to
  "the whole output fits."

## Positive findings worth relaying upstream

- Prebuilt nightly binaries (added ~mid-2026) reduce toolchain setup
  from an OCaml build to a download; this repo's whole pipeline runs
  from them (decision record 0006).
- A greenfield crate written in the friendly subset from day one
  translated with **zero axioms** and proved end-to-end (codec round
  trip, both state machines) — evidence for the "write in the subset
  from the start" methodology this project exists to demonstrate.
