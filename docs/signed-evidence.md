# Signed evidence

An evidence pack ([usage](usage.md#evidence-pack)) is consistent on its own:
`SHA256SUMS` shows that its files belong together. It does not show who wrote
them. With `sign: "true"` the action signs the pack with a
[GitHub artifact attestation](https://docs.github.com/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds)
(Sigstore), so anyone can check, later and without network access, that the
pack is complete, unchanged, and was produced by a given repository's
workflow run at a given commit.

```yaml
permissions:
  contents: read
  id-token: write        # to get a signing certificate for this run
  attestations: write    # to store the attestation
jobs:
  pqassay:
    runs-on: ubuntu-latest
    steps:
      # ... checkouts as in docs/usage.md ...
      - uses: roei10101/pqassay@v0
        with:
          evidence: "true"
          sign: "true"
```

Public repositories can always sign (Sigstore's public-good instance).
Private and internal repositories need GitHub Enterprise Cloud (GitHub's own
Sigstore instance). Without the permissions, from a fork, or on a plan
without attestations, the action prints a warning and uploads the pack
unsigned; the gate's result never depends on signing.

## What is signed

One [in-toto statement](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md),
signed by `actions/attest` (v4.2.2, pinned by commit), stored in the pack as
`attestation.sigstore.json` and in the repository's attestations:

- **subjects**: every file listed in `SHA256SUMS`, by name and SHA-256
  (`evidence.md`, `result.json`, `report.md`, `run.json`, `cbom.json` and,
  when enabled, the compliance report). The CBOM is therefore signed too.
- **predicate** (`predicate-v1`, below): the run's outcome, so a verifier
  reads it from signed data.
- **certificate** (issued by Sigstore from GitHub's OIDC token for the run):
  repository, workflow file and ref, commit, event and workflow run URL.

### Predicate v1

Type `https://github.com/roei10101/pqassay/blob/main/docs/signed-evidence.md#predicate-v1`:

| Field | Content |
| --- | --- |
| `tool`, `tool_repository`, `tool_ref` | `pqassay` and the action as named in the workflow's `uses:` line |
| `result` | `pass`, `fail` or `error` |
| `scope`, `strict` | as in `result.json` |
| `checks` | every check id and its status (`pass`, `warn`, `fail`) |
| `repository`, `commit`, `ref`, `run_url`, `generated_at` | as in `run.json` |

## Strongest: the reusable workflow

Call pqassay's reusable workflow instead of the action. Its steps run the
gate and sign the pack, and the signing certificate then names
`roei10101/pqassay/.github/workflows/pqassay.yml@<ref>` instead of your
workflow. Your workflow can choose the inputs, but cannot change what the
signed steps do:

```yaml
name: pqassay
on: pull_request_target      # secure mode; pull_request also works
jobs:
  pqassay:
    permissions:
      contents: read
      pull-requests: write   # PR comment
      id-token: write        # signing
      attestations: write    # signing
    uses: roei10101/pqassay/.github/workflows/pqassay.yml@v0
    with:
      config: pqassay.yml
      compliance: all        # optional
```

The workflow checks out pqassay at exactly its own commit and runs the
action from there. On `pull_request_target` it uses secure mode on its own
(base revision for `pqassay.yml`, the pull request only as the build
context). `evidence` and `sign` default to `true`; the other inputs match
the action's. Verify with
`--signer-workflow roei10101/pqassay/.github/workflows/pqassay.yml`, and
check that the predicate's `tool_ref` (or the certificate's signer ref,
which the verifier prints) is a release you trust. The reusable workflow
needs the `job.workflow_sha` context, which GitHub Enterprise Server does
not have.

## Verify a pack

Download the evidence artifact, then:

```sh
# Once, with network access (or copy the file to the offline machine):
gh attestation trusted-root > trusted_root.jsonl

# Offline:
python3 checks/attestation.py verify pqassay-evidence/ \
    --repo acme/web \
    --signer-workflow acme/web/.github/workflows/pqassay.yml \
    --trusted-root trusted_root.jsonl
```

`checks/attestation.py` is a single file that needs only Python 3 and, for
the signature, the GitHub CLI (`gh`); no pqassay installation and no token.
The self-test verifies a freshly signed pack this way on every change. It checks
three layers and says which ones it could do:

1. **Integrity**: every file in `SHA256SUMS` is present and unchanged, and
   the pack holds no other file.
2. **Statement**: the signed subjects are exactly the `SHA256SUMS` entries,
   and the signed predicate agrees with `result.json` and `run.json`.
3. **Signature**: `gh attestation verify` checks the Sigstore signature, the
   certificate chain and the transparency log entry against the trusted
   root, the signer repository (`--repo`) and, if given, the workflow
   (`--signer-workflow`). The certificate's commit and workflow run must
   then match `run.json`.

| Exit code | Meaning |
| --- | --- |
| 0 | Verified: complete, unchanged, signed by the expected repository's run |
| 1 | A check failed (the output names it) |
| 2 | Usage error |
| 3 | Integrity only: the files match `SHA256SUMS`, but no signature was verified (unsigned pack, or no `gh`) |

Without `--repo` the expected repository is taken from the pack itself, and
the output says so: pass it to check against the repository you expect.
Without `--trusted-root`, `gh` fetches the trusted root online.

## Trust model

A verified pack shows:

- The files are exactly the ones the workflow run wrote, and none is missing
  or added.
- They were signed during a GitHub Actions run of the named repository and
  workflow, at the named commit, at the time recorded in the transparency
  log. The signing key existed only for that run.
- The result and every check status in the predicate are the ones that run
  recorded.

It does not show:

- **That pqassay ran unmodified, when you use the action directly.** The
  signer is then the repository's own workflow, so anyone who can change
  that workflow can make it sign whatever it likes, for example by
  replacing the action with a script that writes a passing result. Use the
  reusable workflow (above) to close this gap. Otherwise pin
  `--signer-workflow` to a workflow file on a protected branch, require
  reviews for changes to `.github/workflows/`, and check that the
  predicate's `tool_repository` and `tool_ref` name a pqassay release.
- **Which pull request code was tested in secure mode.** With
  `pull_request_target` the run, and so the certificate, belongs to the
  base branch commit; the pull request's code is the `source` checkout.
  With `pull_request` the commit is the merge commit GitHub created.
- **That the checks are right or complete.** See
  [What this record does not show](usage.md#evidence-pack) and the
  compliance report's "What this report does not prove".
- **Revocation.** Offline, a key compromised after the trusted root was
  fetched is not detected. Fetch the trusted root after the pack was signed;
  Sigstore rotates keys a few times a year.
- **Repository renames.** The certificate names the repository by name.
  GitHub's
  [offline verification guide](https://docs.github.com/en/enterprise-cloud@latest/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline)
  explains how to compare the repository id when a name may have been
  reused.

Privacy: for public repositories the signature is recorded in Sigstore's
public transparency log (Rekor) with the repository, workflow and commit,
all of which are public already. Private repositories use GitHub's
instance, which has no public log.

Keep the pack: workflow artifacts expire (at most 90 days by default). The
attestation itself stays in the repository's attestations and can be
fetched for any file of the pack with
`gh attestation download evidence.md -R acme/web`.
