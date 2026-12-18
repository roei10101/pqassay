Signed evidence: action input `sign` attests the evidence pack with a
GitHub artifact attestation (Sigstore, `actions/attest`), covering every
file in `SHA256SUMS` (the CBOM included) and a predicate with the result
and every check status, and stores the bundle as
`attestation.sigstore.json`. `checks/attestation.py verify` checks
integrity, the signed statement and, with `gh`, the signature, offline
with `--trusted-root`. Trust model in `docs/signed-evidence.md`.
