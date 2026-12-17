# Releasing pqassay

Releases are cut by pushing a version tag. The release workflow
(`.github/workflows/release.yml`) does the rest, and refuses to release if
anything is off.

## Steps

1. On `main`, move the `## [Unreleased]` section of `CHANGELOG.md` under a new
   heading `## [0.1.0] - YYYY-MM-DD` (keep an empty `## [Unreleased]` above
   it), update the version in the README's and docs/quickstart.md's
   `git clone --branch vX.Y.Z` commands, `TOOL_VERSION` in checks/pqassay.py
   and the README status line, and merge
   that change.
2. Wait for the `publish reference images` workflow on that commit to finish.
3. Tag the merge commit and push the tag:

   ```sh
   git tag -a v0.1.0 -m "pqassay 0.1.0"
   git push origin v0.1.0
   ```

The workflow then:

- checks that the tag is `vMAJOR.MINOR.PATCH`, that the tagged commit is on
  `main`, and that `CHANGELOG.md` has a section for the version;
- runs the full self-test (unit tests, every example, the action itself);
- checks that every reference image of that commit is published on GHCR, so
  users pull them instead of building them;
- creates the GitHub release with the changelog section as its notes
  (0.x versions are marked as pre-releases, i.e. betas);
- moves the major tag (`v0`) to the release, so `uses: ...@v0` gets it.

If any step fails, nothing is released and the major tag is not moved. Fix
the problem, delete the tag (`git push origin :v0.1.0`) and tag again.

## Before the first release (v0.1.0)

Open items, each Roei's decision; none is done by a workflow:

- [x] Rename the GitHub repository from `pqproof` to `pqlitmus` (done
      2026-12-17; GitHub redirects the old URLs).
- [ ] Rename the GitHub repository from `pqlitmus` to `pqassay` (the
      name `pqlitmus` clashes with an existing post-quantum TLS scanner at
      pqlitmus.com). `TOOL_REPOSITORY`, the
      schema `$id`s and the documented URLs point to the new name.
- [ ] Make every GHCR package under `pqassay/` public. The release workflow
      refuses to release while one is missing or private.
- [x] Turn on immutable releases (below).
- [x] Replace the README's "pre-release" status with the release
      status (beta, 2026-12-17).
- [ ] For a Marketplace listing: check that the name `pqassay` is free there,
      on PyPI and for the domains you want; the action's description already
      fits the Marketplace's 125 characters.
- [x] Move the `Unreleased` section of `CHANGELOG.md` to `0.1.0` (step 1
      above). Tagging follows the merge.

## Repository settings (one time)

- Settings > General > Releases: turn on immutable releases, so a published
  release and its tag cannot be changed afterwards.
- The GHCR packages under `pqassay/` must be public.

## What users should pin

The README recommends pinning the action by full commit SHA (with the version
in a comment), and offers `@v0` for those who want fixes automatically.
