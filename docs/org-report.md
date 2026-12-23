# Organisation report

*(unreleased)* Each pqassay run answers for one repository. A security team
that owns many repositories asks which of them have migrated, which fail,
and which have not been checked lately. `checks/org_report.py` reads the
evidence packs the action left in each repository and shows the newest
result of each in one table.

```sh
python3 checks/org_report.py packs/ --out org-report/ --max-age-days 30 --check
```

| Argument | Meaning |
| --- | --- |
| `PATH ...` | Evidence pack directories, `result.json` files, or directories that contain them (searched six levels deep) |
| `--out DIR` | Where `org-report.md` and `org-report.json` are written |
| `--max-age-days N` | Results older than this, or without a date, are marked stale (default 30) |
| `--check` | Exit code 1 when a shown result failed, could not run, is stale or comes from an altered pack; 0 otherwise. Without it the exit code is 0 whenever the report was written |

Exit code 2 means no report was written: no `result.json` was found, or a
file is not a pqassay result.

## What it shows

- Totals: how many repositories pass, fail or could not run, how many
  negotiated a post-quantum key exchange, how many are stale, and how many
  packs are altered or have no checksums.
- The checks that fail most often across repositories.
- One row per repository and scope (a repository that runs pqassay for
  several roles, for example a server and an SSH client, gets one row per
  scope). The row shows the newest run: result, the key exchange a default
  post-quantum capable peer got, failed and warned checks, time, commit, a
  link to the run, and how many older runs were found.
- Integrity: when a pack has `SHA256SUMS`, every file it lists is checked,
  and it must list `result.json` and `run.json`, the files the report reads.
  A mismatch or a missing line marks the pack as altered and puts it at the
  top. A matching
  `SHA256SUMS` shows that the files agree with each other, not who wrote
  them; verify signed packs with `python3 checks/attestation.py verify`
  ([signed evidence](signed-evidence.md)).

The repository, commit, time and run link come from the pack's `run.json`.
A bare `result.json` without it is shown under its directory name, undated
and therefore stale. A time more than an hour after the report's own is
treated as undated too, so a wrong or forged date cannot hide the newer runs
of its repository. All text from the packs is escaped, and only `https`
links are kept.

## Collecting the packs

The action uploads the evidence pack as the artifact `pqassay-evidence` when
`evidence: "true"` (the name is the input `evidence-artifact-name`). With
the GitHub CLI, the newest pack of each repository of an organisation on
its default branch can be downloaded like this (`ORG` and the workflow file
name `pqassay.yml` are yours):

```sh
gh repo list ORG --limit 1000 --json nameWithOwner --jq '.[].nameWithOwner' |
while read -r repo; do
  run=$(gh run list --repo "$repo" --workflow pqassay.yml --branch main \
        --limit 1 --json databaseId --jq '.[0].databaseId')
  [ -n "$run" ] || continue
  gh run download "$run" --repo "$repo" --name pqassay-evidence \
     --dir "packs/$repo" || echo "no evidence pack: $repo" >&2
done
python3 checks/org_report.py packs/ --out org-report/
```

Artifacts expire after `evidence-retention-days` (90 by default), so a
scheduled job that collects the packs and keeps the report is the usual
setup. A repository without a recent pack then shows up as stale or not at
all.
