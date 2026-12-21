The container image accepts a working directory and `TMPDIR` inside a
mounted volume, not only at its mount point, so it runs in CI build
directories such as GitLab's `/builds/<group>/<project>`.
