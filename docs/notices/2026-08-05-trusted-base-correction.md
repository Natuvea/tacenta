# Notice: corrected trusted base

**Issued 2026-08-05. Correction applied to `docs/claims.md`.**

This record is kept deliberately. `docs/claims.md` is the assurance ledger, and
the honest thing to do with a correction to it is to preserve the correction,
dated, rather than quietly delete the fact that it was ever wrong.

Until this correction, the *Assumed — the trusted base* section of
`docs/claims.md` opened with "**The cryptography is libsignal's, in full**", and
six other passages agreed with it. **libsignal was removed from this product
entirely on 2026-08-04** (decision record 0075). `Cargo.lock` has carried zero
occurrences of it since, and two CI guards keep it that way — one over the
resolved dependency graph, one over compiled artifacts.

So for one day `docs/claims.md` named, as the foundation everything else rests
on, a dependency that was not there. The cryptography is tacenta-core's.

**This matters more than an ordinary stale line.** The trusted-base section is
where a reader decides what to examine and what to take on faith. Pointing it at
the wrong component does not merely misinform; it misdirects the effort of anyone
auditing from it. External reviewers began work on 2026-08-05 with the
uncorrected text available to them, and have been sent this correction as a diff
rather than left to notice it.

Seven passages changed: the signature-unforgeability parenthetical, the
protocol-layer model's provenance, what is refined against it, the networked
capstone's crypto, the trusted base, the pinned-dependency line, and the shipping
provider — which had reversed. Nothing about the *proofs* changed; no theorem in
this repository was ever about libsignal. What changed is the accuracy of the
prose around them.
