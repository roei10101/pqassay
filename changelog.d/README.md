# Changelog fragments

Every pull request with a user-visible change adds one file here instead of
editing CHANGELOG.md, so pull requests never conflict over the changelog.

    changelog.d/<name>.<category>.md

- `<name>`: anything unique, lower case, e.g. the branch name.
- `<category>`: one of the Keep a Changelog headings: `added`, `changed`,
  `deprecated`, `removed`, `fixed`, `security`.
- Content: one changelog entry in Markdown, written for users, without the
  leading `- `. Wrap lines as in CHANGELOG.md. A change that belongs under
  two headings gets two files.

Example, `changelog.d/starttls-postgres.added.md`:

    STARTTLS servers: `starttls: postgres` in the `server:` section makes
    every OpenSSL probe upgrade the connection first.

`python3 tools/changelog.py check` validates the fragments (the unit tests
run it too), `python3 tools/changelog.py preview` prints the notes the next
release would get, and `python3 tools/changelog.py release X.Y.Z` moves them
into CHANGELOG.md at release time (see docs/releasing.md).
