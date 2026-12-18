`image:` in any role of pqassay.yml: test a prebuilt image (from the
runner's Docker daemon, or pulled) instead of building one from
`dockerfile` and `context`, for images that need their own build steps.
Cannot be combined with `dockerfile`/`context` or with `compare-base`.
See "Testing a prebuilt image" in docs/usage.md.
