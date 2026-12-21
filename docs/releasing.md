# Releasing pqassay

Releases are cut by pushing a version tag. The release workflow
(`.github/workflows/release.yml`) does the rest, and refuses to release if
anything is off.

## Steps

1. On a branch from `main`, run `python3 tools/changelog.py release X.Y.Z`:
   it moves every changelog fragment in `changelog.d/` into a new section
   `## [X.Y.Z] - <today>` of `CHANGELOG.md` (under the empty
   `## [Unreleased]`) and deletes the fragments. Read the section and edit
   it if needed (for example a short introduction). Then set the version
   everywhere users copy it from:
   `TOOL_VERSION` in checks/pqassay.py, the README's status line and
   `git clone --branch vX.Y.Z` command, the same command in
   docs/quickstart.md, and the pinning example in docs/usage.md.
   `python3 tools/check_version.py X.Y.Z` lists any place still on the old
   version; the unit tests fail while they disagree. Merge that change.
2. Wait for the `publish reference images` workflow on that commit to finish.
3. Tag the merge commit and push the tag:

   ```sh
   git tag -a vX.Y.Z -m "pqassay X.Y.Z"
   git push origin vX.Y.Z
   ```

The workflow then:

- checks that the tag is `vMAJOR.MINOR.PATCH`, that the tagged commit is on
  `main`, that `CHANGELOG.md` has a section for the version and no
  fragment is left in `changelog.d/`, and that
  `tools/check_version.py` finds that version in every place it looks;
- runs the full self-test (unit tests, every example, the action itself);
- checks that every reference image of that commit is published on GHCR, so
  users pull them instead of building them;
- creates the GitHub release with the changelog section as its notes
  (a full release, not a pre-release, so that it becomes "Latest" and can
  be listed on the Marketplace);
- moves the major tag (`v0`) to the release, so `uses: ...@v0` gets it.

If any step fails, nothing is released and the major tag is not moved. Fix
the problem, delete the tag (`git push origin :vX.Y.Z`) and tag again.

## Before each release

- Every pull request meant for the release is merged and the self-test on
  `main` is green.
- The README and docs/usage.md describe only inputs and options that the
  release contains: users read them on `main` but run `@v0`.
- `changelog.d/` has a fragment for every user-visible change, including
  new action inputs and configuration keys (`python3 tools/changelog.py
  preview` shows them as release notes).

## After each release

GitHub does not list a new release on the Marketplace by itself, and the
API cannot do it, so the owner does it by hand:

1. Open the release on GitHub and choose **Edit**.
2. Tick **Publish this Action to the GitHub Marketplace** and wait for
   "Everything looks good!".
3. Keep the categories **Security** (primary) and **Testing**.
4. Choose **Update release** and confirm with two-factor authentication.

The listing is https://github.com/marketplace/actions/pqassay. Its page is
built from `action.yml` (name, description of at most 125 characters,
branding) and the README.

## Repository settings (one time)

- Settings > General > Releases: turn on immutable releases, so a published
  release and its tag cannot be changed afterwards.
- The GHCR packages under `pqassay/` must be public.
- The ruleset for `main` uses the merge queue and requires the single
  status check `required checks` (job `required` of the self-test
  workflow), which passes only when every self-test job passed. Require
  that one name rather than the individual jobs: their names change with
  the example shards, and a new job is covered as soon as it is added to
  that job's `needs` (a unit test enforces it).
- What a run tests depends on its event (`tests/select_examples.py`). Pull
  requests run the unit tests plus only the end-to-end jobs their change can
  affect: none for documentation, only the changed examples for a change to
  examples, everything for any other change. The merge queue, pushes to
  `main` and the release workflow always run the full set, so nothing lands
  on `main` without every example passing.

## What users should pin

The README recommends pinning the action by full commit SHA (with the version
in a comment), and offers `@v0` for those who want fixes automatically.
