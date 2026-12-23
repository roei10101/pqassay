# Contributing to pqassay

## Pull requests

- One focused change per pull request; `main` squash-merges them.
- Every new check ships with an example it must catch (`examples/`, with its
  expected result in `tests/expected.json`).
- Run the unit tests before pushing: `python3 -m unittest discover -s tests`.

## Code layout

`checks/pqassay.py` is the entry point: the command line, `run_checks`, the
outputs and `TOOL_VERSION`. Everything else lives in modules next to it, one
responsibility each: `pq_constants`, `pq_config` (pqassay.yml), `dockerops`
(every docker call), `pq_probes`, the check modules (`pq_server_checks`,
`pq_client_checks`, `pq_chain`, `pq_shares`, ...), the roles
(`pq_server_role`, `pq_client_role`) and `pq_report`. Each module lists its
names in `__all__`, and `pqassay.py` re-exports them, so `pqassay.<name>`
keeps working.

- No module in `checks/` imports `pqassay`; import a name from the module
  that defines it.
- In tests, patch a name in the module that defines it
  (`mock.patch.object(dockerops, "docker")`), and call a name that tests
  patch as `<module>.<name>` so the patch reaches it.
  `tests/test_patch_targets.py` fails otherwise.

## Changelog

Do not edit `CHANGELOG.md` in a pull request. Add a fragment instead, one
file per user-visible change:

    changelog.d/<name>.<category>.md

`<category>` is `added`, `changed`, `deprecated`, `removed`, `fixed` or
`security`; the file holds the entry's text without the leading `- `. See
[changelog.d/README.md](changelog.d/README.md). The unit tests fail on a
malformed fragment or on entries written into the `Unreleased` section of
`CHANGELOG.md`. Fragments are assembled into `CHANGELOG.md` when a version is
released ([docs/releasing.md](docs/releasing.md)).
