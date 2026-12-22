# GitHub Enterprise Server *(unreleased)*

pqassay runs on GitHub Enterprise Server (GHES) as the same composite action
as on github.com. A few steps of the action use GitHub features that GHES
does not have; the action detects GHES (its API URL ends in `/api/v3`),
skips those steps and prints a warning that names each one. Everything else,
the checks, the pull request comment, the step summary and the exit code,
works as on github.com.

This guide has not been run on a real GHES instance yet. The behaviour
described here follows from GitHub's documentation of each feature and from
the workflow tests in `tests/test_workflows.py`. Please open an issue with
what you see if anything differs.

## What your instance needs

- **Access to the action.** Workflows on GHES can use actions from github.com
  when an administrator enables GitHub Connect with automatic access to
  github.com actions. Without it, copy the action into your instance with
  the `actions-sync` tool and refer to it as `<your-org>/pqassay@<version>`.
- **Runners with Docker.** pqassay builds your image and starts the reference
  peers and test clients as containers, so the job needs a Linux runner
  where the runner user can use Docker, as on github.com's `ubuntu-latest`.
- **Network from the runner** for the images: pqassay pulls each prebuilt
  reference image from `ghcr.io/roei10101/pqassay/...`, and builds it from
  `reference/` when the pull fails. A local build downloads base images and
  the sources the Dockerfile names (for example the OpenSSL release from
  github.com), so a runner with no route to either cannot run the checks.
  The run's report names, under "How this was tested", whether each image
  was pulled or built.

## What works differently

| Feature | On GHES |
| --- | --- |
| Checks, exit code, step summary | Same as on github.com |
| PR comment (`comment: "true"`) | Same; posted through your instance's API (`GITHUB_API_URL`) |
| `comment: artifact` (fork pull requests) | Skipped with a warning: it hands the result to a second workflow through an artifact, which needs `actions/upload-artifact` v4 or later. Use [secure mode](usage.md#recommended-secure-mode-pull_request_target) with `comment: "true"` instead |
| Evidence pack upload (`evidence: "true"`) | Skipped with a warning; the pack is still written to the `evidence-path` output. Upload it yourself, see below |
| Signing (`sign: "true"`) | Skipped with a warning: GHES has no artifact attestations. `SHA256SUMS` in the pack still covers every file |
| Code scanning (`code-scanning: "true"`) | Needs GitHub Advanced Security on the instance. The upload step does not fail the job; if your server rejects the pinned `github/codeql-action` version, set `code-scanning: "false"` and upload `sarif-path` with the version your instance documents |

GitHub documents that `actions/upload-artifact` v4 and later is not
supported on GHES and that v3.2.2 is the version to use there, and that
artifact attestations are not supported on GHES.

## Uploading the evidence pack

Leave `evidence` at its default and upload the directory from the
`evidence-path` output with `actions/upload-artifact` v3.2.2:

```yaml
      - id: pqassay
        uses: roei10101/pqassay@v0
      - uses: actions/upload-artifact@c6a366c94c3e0affe28c06c8df20a878f24da3cf # v3.2.2
        if: always()
        with:
          name: pqassay-evidence
          path: ${{ steps.pqassay.outputs.evidence-path }}
          retention-days: 90
```

The same works for the report, the JSON result and the CBOM, from the
`report-path`, `json-path` and `cbom-path` outputs.
