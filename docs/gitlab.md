# GitLab CI *(unreleased)*

pqassay runs in GitLab CI from its container image, with a Docker-in-Docker
service that builds and runs your application, the reference peers and the
test clients. Failed checks show in the merge request's test report; the
Markdown report, the JSON result and the CBOM are job artifacts.

The image is published as `ghcr.io/roei10101/pqassay:<version>` (and
`:<major>`) from the release after 0.2.0 on.

## The job

Add this to `.gitlab-ci.yml`, with `pqassay.yml` at the root of the
repository (see [usage](usage.md); `pqassay init` writes a first one):

```yaml
pqassay:
  stage: test
  image:
    name: ghcr.io/roei10101/pqassay:0
    entrypoint: [""]
  services:
    - name: docker:29-dind
      alias: docker
  variables:
    DOCKER_HOST: tcp://docker:2376
    DOCKER_TLS_CERTDIR: "/certs"
    DOCKER_TLS_VERIFY: "1"
    DOCKER_CERT_PATH: "/certs/client"
    TMPDIR: "$CI_PROJECT_DIR/.pqassay-tmp"
  script:
    - mkdir -p "$TMPDIR"
    - >-
      python3 /opt/pqassay/checks/pqassay.py --config pqassay.yml
      --markdown-out pqassay-report.md --json-out pqassay-result.json
      --cbom-out pqassay-cbom.json --junit-out pqassay-junit.xml
  artifacts:
    when: always
    paths:
      - pqassay-report.md
      - pqassay-result.json
      - pqassay-cbom.json
    reports:
      junit: pqassay-junit.xml
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

The job fails when the gate fails (exit code 1) or the run could not judge
the application (exit code 2), like the GitHub Action.

## Why it looks like this

- **`entrypoint: [""]`**: the image's entrypoint is pqassay itself; GitLab
  needs a shell to run `script`.
- **Docker-in-Docker** needs a runner in privileged mode. GitLab.com's
  hosted Linux runners (`saas-linux-*`) are; on your own runners, set
  `privileged = true` and, for TLS, `volumes = ["/certs/client", "/cache"]`
  in `config.toml`
  ([GitLab's Docker-in-Docker guide](https://docs.gitlab.com/ci/docker/docker_in_docker/)).
  The pqassay image does not set `DOCKER_HOST` by itself, so the job does.
- **`TMPDIR` inside the project directory**: pqassay mounts temporary
  directories into the test containers, and the Docker-in-Docker daemon
  looks those paths up in its own file system. GitLab shares the build
  directory (`/builds`) between the job and its services, so a directory
  under `$CI_PROJECT_DIR` has the same path in both. pqassay stops with a
  message that says so when `TMPDIR` is not on a mounted volume.
- **Rules**: merge request pipelines show the test report in the merge
  request; the default branch keeps a record of each merge.

## Differences from the GitHub Action

- No merge request comment and no code scanning alerts: the merge
  request's test report shows the failed checks with their summary and
  details; the full report is the `pqassay-report.md` artifact.
- Verified fixes are off unless you add `--suggest-fixes`; they are then
  written into the report only, with no suggestion comments.
- Every job starts a new Docker daemon, so the reference peers are pulled
  from GHCR and your image is built from scratch each time.
- The merge request's code runs in the job, as GitLab runs every job. The
  application under test runs as containers on an internal Docker network,
  with all capabilities dropped and a read-only root file system
  ([how it runs your code](usage.md#how-it-runs-your-code)). Do not give the
  job secrets it does not need.

## What was tested

The job was run in a local copy of GitLab's Docker executor layout: a
`docker:29-dind` service with TLS (`DOCKER_TLS_CERTDIR=/certs`), a volume
at `/builds` shared by the job and the service, the job in
`/builds/<group>/<project>` with the variables above, and the image built
from this repository. It has not been run on GitLab.com itself.
