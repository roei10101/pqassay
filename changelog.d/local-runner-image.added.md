A container image of pqassay (Dockerfile at the repository root) runs the
checks with Docker only, without Python or a clone: it drives the host's
Docker daemon through its socket. pqassay stops with the exact command
when the temporary directory or the working directory is not mounted
from the host. Releases publish it as `ghcr.io/<owner>/<repo>:<version>`.
