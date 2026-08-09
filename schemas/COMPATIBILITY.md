# Package protocol compatibility and migration policy

WinIR package protocol components use independent semantic schema versions.
Version `1.0.0` readers are deliberately exact-version readers: they accept only
versions explicitly listed in `protocol-compatibility-v1.json`.

An unknown, malformed, or future version is rejected before evidence is
interpreted. The verifier does not guess field meanings, ignore an unknown
terminal state, or silently coerce a newer document into the current model.

Future migrations must satisfy all of these rules:

1. The original ZIP and receipt remain byte-for-byte immutable.
2. Migration occurs in a separate derived output directory.
3. The migration report records the source ZIP SHA-256, source and destination
   schema versions, adapter identity, every lossy field, and all validation
   results.
4. A migration that cannot preserve a security- or coverage-relevant meaning is
   rejected rather than approximated.
5. Adding a readable version requires fixtures for both accepted and rejected
   versions and an update to the compatibility manifest.

This fail-closed policy favors evidentiary accuracy over permissive parsing.
