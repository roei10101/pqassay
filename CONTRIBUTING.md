# Contributing to pqassay

## Pull requests

- One focused change per pull request; `main` squash-merges them.
- Every new check ships with an example it must catch (`examples/`, with its
  expected result in `tests/expected.json`).
- Run the unit tests before pushing: `python3 -m unittest discover -s tests`.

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
