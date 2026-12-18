Reusable workflow `.github/workflows/pqassay.yml`: runs the gate with
pqassay's own steps (secure mode on `pull_request_target`) and signs the
pack, so the signing certificate names pqassay's workflow rather than the
caller's, and a verifier can require it with `--signer-workflow`.
