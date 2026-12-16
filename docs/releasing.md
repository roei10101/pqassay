# Releasing pqlitmus

Releases are cut by pushing a version tag. The release workflow
(`.github/workflows/release.yml`) does the rest, and refuses to release if
anything is off.

## Steps

1. On `main`, move the `## [Unreleased]` section of `CHANGELOG.md` under a new
   heading `## [0.1.0] - YYYY-MM-DD` (keep an empty `## [Unreleased]` above
   it) and merge that change.
2. Wait for the `publish reference images` workflow on that commit to finish.
3. Tag the merge commit and push the tag:

   ```sh
   git tag -a v0.1.0 -m "pqlitmus 0.1.0"
   git push origin v0.1.0
   ```

The workflow then:

- checks that the tag is `vMAJOR.MINOR.PATCH`, that the tagged commit is on
  `main`, and that `CHANGELOG.md` has a section for the version;
- runs the full self-test (unit tests, every example, the action itself);
- checks that every reference image of that commit is published on GHCR, so
  users pull them instead of building them;
- creates the GitHub release with the changelog section as its notes;
- moves the major tag (`v0`) to the release, so `uses: ...@v0` gets it.

If any step fails, nothing is released and the major tag is not moved. Fix
the problem, delete the tag (`git push origin :v0.1.0`) and tag again.

## Repository settings (one time)

- Settings > General > Releases: turn on immutable releases, so a published
  release and its tag cannot be changed afterwards.
- The GHCR packages under `pqlitmus/` must be public.

## What users should pin

The README recommends pinning the action by full commit SHA (with the version
in a comment), and offers `@v0` for those who want fixes automatically.
