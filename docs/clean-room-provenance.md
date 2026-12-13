# Clean-room provenance

The cryptographic core the SDK depends on is **tacenta-core**, an independent
implementation of published messaging-protocol specifications (X3DH, the
Double Ratchet, PQXDH, and the post-quantum ML-KEM constructions, plus XEdDSA),
developed and maintained in its own repository under the
Apache-2.0 licence.

tacenta-core was written against the published specifications, not against
another implementation's source. The boundary its authors worked to — what
counts as a published specification, and how any third-party software was used
only through its public, documented interface — is stated in tacenta-core's own
method documentation.

tacenta-core and Tacenta are not affiliated with, endorsed by, or sponsored by
Signal Messenger LLC or the Signal Foundation. "Signal" and "libsignal" are used
only to name the published protocols and third-party software they refer to.

See also `docs/decisions/0075-libsignal-is-removed-entirely.md` for the removal
record and the state of the product's dependency graph.
