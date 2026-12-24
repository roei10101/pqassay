"""Tests for checks/init_config.py (pqassay init). No Docker needed."""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import pqassay  # noqa: E402
import init_config  # noqa: E402

ROLES = ("server", "client", "ssh-server", "ssh-client", "kat", "endpoint", "upstream")


def run_init(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = pqassay.main(["init", *argv])
    return code, out.getvalue(), err.getvalue()


class ExamplesTest(unittest.TestCase):
    def test_init_agrees_with_the_hand_written_example_configs(self):
        """Every example with one server or SSH server role built from its
        own Dockerfile: init guesses the same role, port, STARTTLS protocol
        and Dockerfile as the example's pqassay.yml."""
        compared = 0
        for directory in sorted((ROOT / "examples").iterdir()):
            config = directory / "pqassay.yml"
            if not config.is_file():
                continue
            data = pqassay.parse_config_text(config.read_text(encoding="utf-8"))
            roles = [r for r in ROLES if r in data]
            if roles not in (["server"], ["ssh-server"]) or "image" in data[roles[0]]:
                continue
            section = data[roles[0]]
            chosen, _ = init_config.choose(init_config.scan(directory))
            got = [(c.role, c.port, c.starttls, c.dockerfile.as_posix()) for c in chosen
                   if c.role == roles[0]]
            expected = (roles[0], int(section["port"]), section.get("starttls"),
                        section.get("dockerfile", "Dockerfile"))
            with self.subTest(example=directory.name):
                self.assertEqual(got, [expected])
            compared += 1
        self.assertGreater(compared, 100)

    def test_init_finds_the_client_role_of_the_client_examples(self):
        """Every example with one TLS or SSH client built from its own
        Dockerfile: init writes that client section, not a server."""
        compared = 0
        for directory in sorted((ROOT / "examples").iterdir()):
            config = directory / "pqassay.yml"
            if not config.is_file():
                continue
            data = pqassay.parse_config_text(config.read_text(encoding="utf-8"))
            roles = [r for r in ROLES if r in data]
            if roles not in (["client"], ["ssh-client"]) or "image" in data[roles[0]]:
                continue
            chosen, _ = init_config.choose(init_config.scan(directory))
            with self.subTest(example=directory.name):
                self.assertEqual([(c.role, c.dockerfile.as_posix()) for c in chosen],
                                 [(roles[0], data[roles[0]].get("dockerfile", "Dockerfile"))])
            compared += 1
        self.assertGreater(compared, 50)

    def test_every_example_port_is_a_usual_tls_or_ssh_port(self):
        """The examples expose the ports real TLS servers use, so none of
        them may get init's "not a usual TLS port" warning."""
        for directory in sorted((ROOT / "examples").iterdir()):
            for cand in init_config.scan(directory):
                with self.subTest(example=directory.name, dockerfile=str(cand.dockerfile)):
                    self.assertFalse([n for n in cand.notes if "not a usual TLS port" in n
                                      or "none is a usual TLS port" in n])


    def test_init_finds_the_load_balancer_directory_of_the_examples(self):
        compared = 0
        for directory in sorted((ROOT / "examples").glob("lb-*")):
            data = pqassay.parse_config_text((directory / "pqassay.yml").read_text())
            expected = Path((data["load-balancers"] or {}).get("path", "."))
            found = init_config.find_load_balancers(directory)
            with self.subTest(example=directory.name):
                self.assertEqual(found.path, expected)
            compared += 1
        self.assertGreaterEqual(compared, 7)


class InitTest(unittest.TestCase):
    def repo(self, files: dict[str, str]) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
        return root

    def test_a_plain_http_port_is_flagged(self):
        # Found on traefik/whoami 1ce75d0: EXPOSE 80, and the TLS listener
        # comes from --port/--cert/--key on the command line.
        root = self.repo({"Dockerfile": "FROM scratch\nCOPY whoami /\nEXPOSE 80\n"
                                        "ENTRYPOINT [\"/whoami\"]\n"})
        code, out, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        text = (root / "pqassay.yml").read_text()
        self.assertIn("port: 80  # guessed: usually plain HTTP; set the port your TLS "
                      "listener uses", text)
        self.assertIn("note: EXPOSE lists 80, and none is a usual TLS port (80 usually serves "
                      "plain HTTP): 80 is written, but set the port the TLS listener uses. If "
                      "a command-line flag or an environment variable sets it, add it under "
                      "'command:' or 'env:'", out)

    def test_an_unusual_port_is_flagged_without_calling_it_http(self):
        cand = init_config.inspect(*self.one("FROM alpine\nEXPOSE 7000 9000\n"))
        self.assertEqual(cand.port, 7000)  # 7000 is in TLS_PORTS (Cassandra TLS)
        cand = init_config.inspect(*self.one("FROM alpine\nEXPOSE 9000\n"))
        self.assertEqual(cand.port_comment, "guessed: not a usual TLS port; set the port "
                                            "your TLS listener uses")
        self.assertNotIn("plain HTTP", cand.notes[0])

    def test_openssl_and_grpc_default_ports_count_as_tls(self):
        for port in (4433, 50051):
            cand = init_config.inspect(*self.one(f"FROM alpine\nEXPOSE 8080 {port}\n"))
            self.assertEqual(cand.port, port)

    def one(self, dockerfile: str) -> tuple[Path, Path]:
        root = self.repo({"Dockerfile": dockerfile})
        return root / "Dockerfile", root

    def test_writes_a_valid_config_and_explains_the_guesses(self):
        root = self.repo({"Dockerfile": "FROM nginx:1.29\nEXPOSE 80 443\n"})
        code, out, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        text = (root / "pqassay.yml").read_text()
        self.assertIn("port: 443  # guessed from EXPOSE", text)
        self.assertIn("EXPOSE lists 80, 443; 443 was picked", out)
        cfg = pqassay.load_config(root / "pqassay.yml")
        self.assertEqual(cfg.server.port, 443)
        self.assertEqual(list(root.glob(".pqassay-init-*")), [])  # validation file removed

    def test_a_last_stage_without_a_server_gets_a_target(self):
        # uptime-kuma's docker/dockerfile: the server is stage "release"
        # (EXPOSE 3001), the last stage uploads build artifacts, and a test
        # stage exposes ports too.
        root = self.repo({"Dockerfile": "FROM node:24 AS build\nRUN npm ci\n"
                                        "FROM node:24-slim AS release\nEXPOSE 8443\n"
                                        "FROM release AS rootless\nUSER node\n"
                                        "FROM node:24 AS pr-test\nEXPOSE 3000 8443\n"
                                        "FROM node:24 AS upload-artifact\nRUN true\n"})
        code, out, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        text = (root / "pqassay.yml").read_text()
        self.assertIn("  target: release  # guessed: the last stage exposes no port; of the "
                      "stages that do (release, pr-test), release is named like the image "
                      "that ships\n", text)
        cfg = pqassay.load_config(root / "pqassay.yml")
        self.assertEqual((cfg.server.target, cfg.server.port), ("release", 8443))

    def test_a_stage_is_picked_only_on_clear_evidence(self):
        cases = {
            # The last stage exposes a port: it is the server, no target.
            "FROM a AS web\nEXPOSE 443\nFROM web AS final\n": (None, ""),
            "FROM a AS web\nEXPOSE 443\nFROM b\nEXPOSE 80\n": (None, ""),
            # One stage exposes a port; the last (an export stage) none.
            "FROM a AS web\nEXPOSE 443\nFROM scratch AS out\nCOPY --from=web /x /\n":
                ("web", "stage web is the only one"),
            # Two stages expose ports and neither has a release-like name.
            "FROM a AS web\nEXPOSE 443\nFROM a AS api\nEXPOSE 8443\nFROM scratch\n":
                (None, "stages web, api do: set 'target:'"),
            # No stage exposes a port.
            "FROM a AS build\nFROM scratch\n": (None, ""),
        }
        for text, (target, words) in cases.items():
            with self.subTest(text=text):
                got, why = init_config.pick_stage(init_config.stage_exposure(text))
                self.assertEqual(got, target)
                self.assertIn(words, why)
        self.assertEqual(init_config.exposed(
            "FROM a AS web\nENV P=443\nEXPOSE $P\nFROM web AS dev\nEXPOSE 80\nFROM scratch\n",
            "DEV").ports, [443, 80])

    def test_does_not_overwrite_without_force(self):
        root = self.repo({"Dockerfile": "FROM nginx\nEXPOSE 8443\n", "pqassay.yml": "keep\n"})
        code, _, err = run_init([str(root)])
        self.assertEqual(code, 2)
        self.assertIn("--force", err)
        self.assertEqual((root / "pqassay.yml").read_text(), "keep\n")
        self.assertEqual(run_init([str(root), "--force"])[0], 0)

    def test_stdout(self):
        root = self.repo({"Dockerfile": "FROM nginx\nEXPOSE 8443\n"})
        code, out, _ = run_init([str(root), "--stdout"])
        self.assertEqual(code, 0)
        self.assertIn("server:\n  dockerfile: Dockerfile\n  port: 8443", out)
        self.assertFalse((root / "pqassay.yml").exists())

    def test_no_dockerfile(self):
        code, _, err = run_init([str(self.repo({"README.md": "x"}))])
        self.assertEqual(code, 1)
        self.assertIn("--endpoint", err)
        self.assertIn("no load balancer TLS settings", err)

    def test_load_balancers_next_to_the_application(self):
        root = self.repo({
            "Dockerfile": "FROM nginx\nEXPOSE 8443\n",
            "deploy/aws/alb.tf": 'resource "aws_lb_listener" "a" {\n  protocol = "HTTPS"\n}\n',
            "deploy/gcp/lb.tf": 'resource "google_compute_ssl_policy" "p" {\n  name = "p"\n}\n',
            "deploy/gcp/other.tf": 'resource "google_compute_ssl_policy" "q" {\n  name = "q"\n}\n'})
        code, out, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        text = (root / "pqassay.yml").read_text()
        self.assertIn("load-balancers:\n  path: deploy  # found 1 AWS load balancer TLS listener "
                      "and 2 Google Cloud SSL policies here", text)
        self.assertIn("load-balancers in deploy:", out)
        cfg = pqassay.load_config(root / "pqassay.yml")
        self.assertEqual((cfg.server.port, cfg.load_balancers), (8443, root / "deploy"))

    def test_every_load_balancer_provider_has_words(self):
        import iac_lb
        self.assertLessEqual(set(iac_lb.ADVICE), set(init_config.PROVIDER_WORDS))

    def test_load_balancers_alone(self):
        root = self.repo({"infra/main.tf": 'resource "aws_lb_listener" "a" {\n'
                                           '  protocol = "TLS"\n}\n'})
        code, _, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        cfg = pqassay.load_config(root / "pqassay.yml")
        self.assertEqual((cfg.server, cfg.load_balancers), (None, root / "infra"))

    def test_no_expose_assumes_a_port_and_says_so(self):
        root = self.repo({"Dockerfile": "FROM python:3.15-slim\nCMD [\"python\", \"s.py\"]\n"})
        code, out, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        self.assertIn("port: 8443  # guessed: no EXPOSE line", (root / "pqassay.yml").read_text())
        self.assertIn("8443 is assumed", out)

    def test_a_client_image_gets_a_client_section(self):
        """An image with no EXPOSE that reads the client variables was
        written for the client contract: no server with a guessed port."""
        root = self.repo({"Dockerfile": "FROM ubuntu:26.04\nCOPY client.sh /client.sh\n"
                                        "CMD [\"/client.sh\"]\n",
                          "client.sh": 'curl --cacert "$PQASSAY_CA_FILE" '
                                       'https://$PQASSAY_HOST:$PQASSAY_PORT/\n'})
        code, out, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        text = (root / "pqassay.yml").read_text()
        self.assertIn("client:\n  dockerfile: Dockerfile\n", text)
        self.assertNotIn("\nserver:", text)
        self.assertNotIn("port:", text)
        self.assertNotIn("add a 'client:' section", text)
        self.assertIn("client.sh reads PQASSAY_HOST or PQASSAY_CA_FILE", out)
        cfg = pqassay.load_config(root / "pqassay.yml")
        self.assertEqual((cfg.server, cfg.client.dockerfile), (None, root / "Dockerfile"))

    def test_an_ssh_client_image_gets_an_ssh_client_section(self):
        root = self.repo({"Dockerfile": "FROM ubuntu:26.04\nCOPY bin/ /usr/local/bin/\n"
                                        "CMD [\"run.sh\"]\n",
                          "bin/run.sh": 'ssh -i "$PQASSAY_SSH_KEY" -p "$PQASSAY_PORT" '
                                        '"$PQASSAY_SSH_USER@$PQASSAY_HOST" true\n'})
        code, out, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        text = (root / "pqassay.yml").read_text()
        self.assertIn("ssh-client:\n  dockerfile: Dockerfile\n", text)
        self.assertIn("add a 'client:' section", text)  # the TLS client role is still open
        self.assertIn("run.sh reads the SSH client variables", out)

    def test_client_variables_in_the_dockerfile_itself(self):
        root = self.repo({"Dockerfile": "FROM curlimages/curl\nCMD curl --cacert "
                                        "$PQASSAY_CA_FILE https://$PQASSAY_HOST:$PQASSAY_PORT/\n"})
        chosen, _ = init_config.choose(init_config.scan(root))
        self.assertEqual([(c.role, c.port) for c in chosen], [("client", None)])

    def test_an_exposed_port_keeps_the_server_role(self):
        """A server that also connects out (a proxy to PQASSAY_HOST, say)
        still serves on its EXPOSE port: the client variables decide only
        when nothing is exposed."""
        root = self.repo({"Dockerfile": "FROM nginx\nCOPY proxy.conf /etc/nginx/\nEXPOSE 8443\n",
                          "proxy.conf": "proxy_pass https://${PQASSAY_HOST};\n"})
        chosen, _ = init_config.choose(init_config.scan(root))
        self.assertEqual([(c.role, c.port) for c in chosen], [("server", 8443)])

    def test_client_files_outside_the_context_are_not_read(self):
        outside = self.repo({"secret.sh": "echo $PQASSAY_HOST\n"})
        root = self.repo({"Dockerfile": f"FROM ubuntu\nCOPY ../{outside.name}/secret.sh /s\n"})
        (root / "link.sh").symlink_to(outside / "secret.sh")
        (root / "Dockerfile").write_text("FROM ubuntu\nCOPY link.sh /s\nCOPY ../x /y\n")
        chosen, _ = init_config.choose(init_config.scan(root))
        self.assertEqual([c.role for c in chosen], ["server"])

    def test_server_and_client_in_one_repository(self):
        root = self.repo({"web/Dockerfile": "FROM nginx\nEXPOSE 443\n",
                          "client/Dockerfile": "FROM ubuntu\nCOPY c.py /\nCMD python3 /c.py\n",
                          "client/c.py": "import os\nhost = os.environ['PQASSAY_HOST']\n"})
        code, _, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        cfg = pqassay.load_config(root / "pqassay.yml")
        self.assertEqual((cfg.server.port, cfg.client.dockerfile),
                         (443, root / "client" / "Dockerfile"))

    def test_server_and_ssh_server_in_one_repository(self):
        root = self.repo({"web/Dockerfile": "FROM nginx\nCOPY nginx.conf /etc/\nEXPOSE 8443\n",
                          "web/nginx.conf": "",
                          "ssh/Dockerfile": "FROM ubuntu:26.04\nRUN apt-get install openssh-server\n"
                                            "EXPOSE 2222\n"})
        code, _, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        cfg = pqassay.load_config(root / "pqassay.yml")
        self.assertEqual((cfg.server.port, cfg.ssh_server.port), (8443, 2222))
        text = (root / "pqassay.yml").read_text()
        self.assertIn("  dockerfile: web/Dockerfile\n  context: web\n", text)

    def test_context_is_the_root_when_copy_sources_live_there(self):
        root = self.repo({"docker/Dockerfile": "FROM nginx\nCOPY conf/nginx.conf /etc/\n"
                                               "EXPOSE 8443\n",
                          "conf/nginx.conf": ""})
        [cand] = init_config.scan(root)
        self.assertEqual((cand.dockerfile.as_posix(), cand.context.as_posix()),
                         ("docker/Dockerfile", "."))

    def test_copy_dot_from_a_directory_of_dockerfiles_builds_from_the_root(self):
        # miniflux/v2: packaging/docker/alpine/Dockerfile holds "ADD . /go/src/app"
        # and is built with "docker build -f packaging/docker/alpine/Dockerfile .".
        dockerfile = ("FROM golang:alpine AS build\nADD . /go/src/app\nRUN make miniflux\n"
                      "FROM alpine\nCOPY --from=build /go/src/app/miniflux /usr/bin/\n"
                      "EXPOSE 8443\n")
        root = self.repo({"packaging/docker/alpine/Dockerfile": dockerfile,
                          "packaging/docker/alpine/Dockerfile.dockerignore": "",
                          "Makefile": "", "main.go": ""})
        [cand] = init_config.scan(root)
        self.assertEqual(cand.context.as_posix(), ".")
        # A service directory with its own files keeps its own context
        # (compose "build: ./api").
        root = self.repo({"api/Dockerfile": "FROM python\nCOPY . /app\nEXPOSE 8443\n",
                          "api/app.py": "", "README.md": ""})
        [cand] = init_config.scan(root)
        self.assertEqual(cand.context.as_posix(), "api")
        # Without "COPY ." nothing changes: the build may need no files.
        root = self.repo({"docker/Dockerfile": "FROM nginx\nEXPOSE 8443\n", "x": ""})
        [cand] = init_config.scan(root)
        self.assertEqual(cand.context.as_posix(), "docker")

    def test_dependency_directories_and_symlinks_are_skipped(self):
        root = self.repo({"node_modules/x/Dockerfile": "FROM node\nEXPOSE 443\n",
                          "app/Dockerfile": "FROM nginx\nEXPOSE 8443\n"})
        (root / "link").symlink_to(root / "node_modules")
        self.assertEqual([c.dockerfile.as_posix() for c in init_config.scan(root)],
                         ["app/Dockerfile"])

    def test_dockerfile_templates_are_skipped(self):
        # nginxinc/docker-nginx: Dockerfile-alpine-slim.template has
        # "FROM alpine:%%ALPINE_VERSION%%"; init picked it over the real
        # mainline/*/Dockerfile files that a script generates from it.
        for name in ("Dockerfile-alpine-slim.template", "Dockerfile.tmpl", "Dockerfile.j2",
                     "Dockerfile.in", "app.dockerfile.tpl"):
            self.assertFalse(init_config.is_dockerfile_name(name), name)
        root = self.repo({
            "Dockerfile-alpine.template": "FROM alpine:%%ALPINE_VERSION%%\nEXPOSE 443\n",
            "gen/Dockerfile": "FROM {{ base_image }}\nEXPOSE 443\n",
            "mainline/alpine/Dockerfile": "FROM alpine:3.23\nEXPOSE 443\n"})
        self.assertEqual([c.dockerfile.as_posix() for c in init_config.scan(root)],
                         ["mainline/alpine/Dockerfile"])
        # A digest is not a placeholder.
        root = self.repo({"Dockerfile": "FROM alpine@sha256:" + "a" * 64 + "\nEXPOSE 443\n"})
        self.assertEqual(len(init_config.scan(root)), 1)

    def test_dockerfile_names_real_repositories_use(self):
        names = ["Dockerfile", "dockerfile", "Dockerfile.alpine", "dockerfile.dev",
                 "debian-base.dockerfile", "app.Dockerfile", "Containerfile",
                 "Containerfile.fedora", "web.containerfile",
                 # ghostunnel names its variants Dockerfile-debian,
                 # Dockerfile-alpine and Dockerfile-distroless.
                 "Dockerfile-debian", "Containerfile-ubi9"]
        for name in names:
            self.assertTrue(init_config.is_dockerfile_name(name), name)
        for name in ("Dockerfile-old", "Dockerfile.bak", "Dockerfile.orig", "old.dockerfile",
                     "Dockerfile-", "Dockerfile.", "dockerfiles", "README.dockerfile.md",
                     ".dockerignore", "docker-compose.yml", "Containerfile~",
                     "Dockerfile.swp"):
            self.assertFalse(init_config.is_dockerfile_name(name), name)
        root = self.repo({"docker/dockerfile": "FROM node:24\nCOPY server /app\nEXPOSE 3001\n",
                          "server/main.js": ""})
        [cand] = init_config.scan(root)
        self.assertEqual((cand.dockerfile.as_posix(), cand.context.as_posix(), cand.port),
                         ("docker/dockerfile", ".", 3001))

    def test_expose_with_variables(self):
        # docker-http-https-echo: ENV HTTP_PORT=8080 HTTPS_PORT=8443, then
        # EXPOSE $HTTP_PORT $HTTPS_PORT. init used to say "no EXPOSE line".
        root = self.repo({"Dockerfile": "FROM node:26-alpine AS build\n"
                                        "FROM node:26-alpine AS final\n"
                                        "ENV HTTP_PORT=8080 HTTPS_PORT=8443\n"
                                        "EXPOSE $HTTP_PORT $HTTPS_PORT\n"})
        [cand] = init_config.scan(root)
        self.assertEqual((cand.port, cand.port_comment), (8443, "guessed from EXPOSE"))
        self.assertEqual(cand.notes, ["EXPOSE lists 8080, 8443; 8443 was picked as the TLS port"])

    def test_variables_follow_docker_rules(self):
        ex = init_config.exposed(
            "# syntax=docker/dockerfile:1\n"
            "ARG TLS_PORT=9443\n"
            "FROM debian:13 AS base\n"
            "ARG TLS_PORT\n"                       # takes the global default
            "ENV LEGACY 4443\n"                    # old ENV form
            "ENV A=${TLS_PORT} \\\n"
            "    # a comment inside a continuation\n"
            "    B=\"443\"\n"
            "EXPOSE ${A}/tcp $LEGACY ${UNSET:-8443} ${B:+5671} $B\n"
            "FROM base\n"                          # ENV carries over, ARG does not
            "EXPOSE ${A} $TLS_PORT\n")
        self.assertEqual(ex.ports, [9443, 4443, 8443, 5671, 443])
        self.assertEqual(ex.unresolved, ["$TLS_PORT"])

    def test_heredoc_bodies_are_not_instructions(self):
        ex = init_config.exposed("FROM debian:13\n"
                                 "RUN <<EOF\nFROM scratch\nEXPOSE 1\nEOF\n"
                                 "COPY <<-'CONF' /etc/app.conf\n\tEXPOSE 2\n\tCONF\n"
                                 "EXPOSE 8443\n")
        self.assertEqual(ex.ports, [8443])

    def test_what_is_not_a_heredoc_hides_nothing(self):
        # A here-string, "<<" inside a word or a quoted string, a "<<" in an
        # instruction that takes no heredoc, and one that never ends: the
        # EXPOSE line after them still counts.
        for line in ("RUN grep x <<<hello", 'RUN echo "a<<b"', "ENV X=<<Y",
                     "RUN cat <<NEVER_ENDS"):
            with self.subTest(line=line):
                ex = init_config.exposed(f"FROM debian:13\n{line}\nEXPOSE 8443\n")
                self.assertEqual(ex.ports, [8443])

    def test_a_value_built_from_an_unknown_variable_is_unknown(self):
        ex = init_config.exposed("FROM debian:13\nENV PORT=${BASE}43\nEXPOSE $PORT\n")
        self.assertEqual((ex.ports, ex.unresolved), ([], ["$PORT"]))

    def test_ssh_program_default_port_when_expose_names_other_ports(self):
        # SFTPGo exposing only its web admin port: its SSH port is the
        # default, not 22.
        [cand] = init_config.scan(self.repo({"Dockerfile": "FROM drakkan/sftpgo:v2.8\n"
                                                           "EXPOSE 8080\n"}))
        self.assertEqual((cand.role, cand.port), ("ssh-server", 2022))
        self.assertEqual(cand.notes, ["EXPOSE does not name it: SFTPGo's default SSH port "
                                      "2022 is assumed"])

    def test_only_the_stages_of_the_built_image_count(self):
        ex = init_config.exposed("FROM golang:1.27 AS build\nEXPOSE 6060\n"
                                 "FROM debian:13\nEXPOSE 8443\n")
        self.assertEqual(ex.ports, [8443])

    def test_unknown_variable_is_named(self):
        root = self.repo({"Dockerfile": "FROM nginx\nEXPOSE $PORT\n"})
        code, out, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        self.assertIn("EXPOSE names $PORT, which the Dockerfile gives no value", out)
        self.assertIn("port: 8443  # guessed: EXPOSE uses a variable with no value here",
                      (root / "pqassay.yml").read_text())

    def test_ssh_servers_that_are_not_sshd(self):
        # Soft Serve (charmbracelet/soft-serve): "# SSH" above EXPOSE 23231;
        # the other ports are HTTP, stats and git.
        soft = self.repo({"Dockerfile": "FROM alpine:latest\n"
                                        "# Expose ports\n# SSH\nEXPOSE 23231/tcp\n"
                                        "# HTTP\nEXPOSE 23232/tcp\n# Git\nEXPOSE 9418/tcp\n"
                                        'ENTRYPOINT [ "/usr/local/bin/soft", "serve" ]\n'})
        [cand] = init_config.scan(soft)
        self.assertEqual((cand.role, cand.port, cand.notes), ("ssh-server", 23231, []))
        self.assertEqual(cand.port_comment, "guessed from EXPOSE and the comment above it")
        # SFTPGo (drakkan/sftpgo): no EXPOSE line; listens on 2022.
        sftpgo = self.repo({"Dockerfile": "FROM golang:1.27-trixie AS builder\n"
                                          "FROM debian:trixie-slim\n"
                                          'CMD ["sftpgo", "serve"]\n'})
        [cand] = init_config.scan(sftpgo)
        self.assertEqual((cand.role, cand.port), ("ssh-server", 2022))
        self.assertEqual(cand.notes, ["no EXPOSE line: SFTPGo's default SSH port 2022 is assumed"])
        code, _, _ = run_init([str(sftpgo)])
        self.assertEqual(code, 0)
        self.assertEqual(pqassay.load_config(sftpgo / "pqassay.yml").ssh_server.port, 2022)
        # Built FROM the published image, with the port it exposes.
        [cand] = init_config.scan(self.repo({"Dockerfile": "FROM drakkan/sftpgo:v2.8\n"
                                                           "EXPOSE 8080 2022\n"}))
        self.assertEqual((cand.role, cand.port), ("ssh-server", 2022))

    def test_ssh_label_over_several_ports(self):
        [cand] = init_config.scan(self.repo({"Dockerfile": "FROM debian:13\n"
                                                           "# HTTPS and SSH\nEXPOSE 443 22\n"}))
        self.assertEqual((cand.role, cand.port), ("ssh-server", 22))
        # A label needs the word: "sshkeys" or an SSH client install is not one.
        [cand] = init_config.scan(self.repo({"Dockerfile": "FROM debian:13\n"
                                                           "RUN apt-get install openssh-client\n"
                                                           "# sshkeys volume\nEXPOSE 8443\n"}))
        self.assertEqual((cand.role, cand.port), ("server", 8443))

    def test_unprivileged_ldap_ports(self):
        # Bitnami's OpenLDAP image exposes 1389 and 1636, osixia's 3890 and
        # 6360: LDAPS (TLS from the first byte) is preferred.
        for ports, port, starttls in (("1389 1636", 1636, None), ("3890 6360", 6360, None),
                                      ("1389", 1389, "ldap"), ("3890", 3890, "ldap")):
            root = self.repo({"Dockerfile": f"FROM debian:13\nEXPOSE {ports}\n"})
            [cand] = init_config.scan(root)
            self.assertEqual((cand.port, cand.starttls), (port, starttls), ports)

    def test_more_servers_are_listed_as_comments(self):
        root = self.repo({"a/Dockerfile": "FROM nginx\nEXPOSE 443\n",
                          "b/Dockerfile": "FROM caddy\nEXPOSE 8443\n"})
        code, _, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        text = (root / "pqassay.yml").read_text()
        self.assertIn("dockerfile: a/Dockerfile", text)
        self.assertIn("#   b/Dockerfile", text)


EDGE_DOCKERFILE = ("FROM ubuntu:26.04\nRUN apt-get install -y nginx-light\n"
                   "COPY nginx.conf /etc/nginx/edge.conf\nCOPY conf.d/ /etc/nginx/edge.d/\n"
                   "EXPOSE 8443\nCMD [\"nginx\", \"-c\", \"/etc/nginx/edge.conf\"]\n")
# The layout of the round-5 test repository: nginx answers / itself and
# forwards /api/ to the compose service "api".
EDGE_NGINX = """events {}
http {
    server {
        listen 8443 ssl;  # server { inside a comment does not count
        server_name edge;
        include /etc/nginx/edge.d/*.conf;
        location / { return 200 "edge\\n"; }
        location /api/ {
            proxy_set_header Host $host;
            proxy_pass http://api:8000/;
        }
    }
}
"""
COMPOSE = """services:
  edge:
    build: services/edge
    ports:
      - "8443:8443"
  api:
    build:
      context: ./services/api
      dockerfile: Dockerfile
    environment:
      - LOG_LEVEL=info
  db:
    image: postgres:18
"""


class InitUpstreamTest(unittest.TestCase):
    """init writes upstream: for nginx in front of a service the repository builds."""

    repo = InitTest.repo

    def mono(self, nginx=EDGE_NGINX, compose=COMPOSE, **extra):
        files = {"services/edge/Dockerfile": EDGE_DOCKERFILE,
                 "services/edge/nginx.conf": nginx,
                 "services/edge/conf.d/tls.conf": "ssl_protocols TLSv1.3;\n",
                 "services/api/Dockerfile": "FROM python:3.14-slim\nEXPOSE 8000\n"
                                            "CMD python3 -m http.server 8000\n",
                 **extra}
        if compose is not None:
            files["compose.yaml"] = compose
        return self.repo(files)

    def test_nginx_in_front_of_a_compose_service(self):
        root = self.mono()
        code, out, _ = run_init([str(root)])
        self.assertEqual(code, 0)
        cfg = pqassay.load_config(root / "pqassay.yml")
        up = cfg.upstream
        self.assertEqual((up.role.dockerfile, up.role.context, up.role.port, up.host, up.path),
                         (root / "services/api/Dockerfile", root / "services/api", 8000,
                          "api", "/api/"))
        text = (root / "pqassay.yml").read_text()
        self.assertIn("upstream:  # guessed: services/edge/nginx.conf forwards to "
                      "http://api:8000/, which is the service 'api' in compose.yaml", text)
        self.assertIn("path: /api/  # a location that forwards to it", text)
        # Checked as the upstream, so not listed as an unchecked Dockerfile.
        self.assertNotIn("#   services/api/Dockerfile", text)
        self.assertIn("upstream from services/api/Dockerfile as 'api', port 8000, path /api/",
                      out)

    def test_upstream_blocks_default_ports_and_the_root_location(self):
        nginx = ("upstream backend { server api:9000 max_fails=3; }\n"
                 "server { listen 443 ssl; location / { proxy_pass https://backend; } }\n")
        up = self.upstream_of(self.mono(nginx=nginx))
        self.assertEqual((up.host, up.port, up.path), ("api", 9000, None))
        up = self.upstream_of(self.mono(nginx="server { location / { proxy_pass https://api; } }"))
        self.assertEqual((up.port, up.path), (443, None))
        up = self.upstream_of(self.mono(nginx="server { location /x { proxy_pass http://api; } }"))
        self.assertEqual((up.port, up.path), (80, "/x"))

    def upstream_of(self, root):
        chosen, _ = init_config.choose(init_config.scan(root))
        return init_config.proxied_application(root, chosen, init_config.scan(root))

    def test_regex_locations_keep_the_default_path_and_say_so(self):
        up = self.upstream_of(self.mono(
            nginx="server { location ~ ^/api/ { proxy_pass http://api:8000; } }"))
        self.assertEqual(up.path, None)
        self.assertIn("regular-expression or named location", up.notes[0])

    def test_without_compose_a_directory_of_that_name(self):
        up = self.upstream_of(self.mono(compose=None))
        self.assertEqual((up.dockerfile, up.host), (Path("services/api/Dockerfile"), "api"))
        self.assertIn("the Dockerfile in services/api/", up.comment)

    def test_no_upstream_without_evidence(self):
        cases = {
            # A service that runs an image is not built from the repository.
            "image only": dict(nginx="server { location / { proxy_pass http://db:5432; } }"),
            # A host that is no service and no directory.
            "unknown host": dict(nginx="server { location / { proxy_pass http://other:1; } }"),
            # Variables, external names and pqassay's reserved names.
            "variable": dict(nginx="server { location / { proxy_pass http://$up; } }"),
            "external": dict(nginx="server { location / { proxy_pass https://example.com; } }"),
            "reserved": dict(nginx="server { location / { proxy_pass http://app-under-test; } }"),
            # A compose file without that service: the directory alone is not enough.
            "not in compose": dict(compose="services:\n  web:\n    build: services/edge\n"),
            "no proxy_pass": dict(nginx="server { location / { return 200; } }"),
        }
        for name, kwargs in cases.items():
            with self.subTest(name):
                self.assertIsNone(self.upstream_of(self.mono(**kwargs)))
        # The hand-written proxy examples name a host ("app") that is no
        # directory and have no compose file: init proposes nothing there.
        for example in ("proxy-good", "haproxy-proxy-good", "envoy-proxy-good"):
            directory = ROOT / "examples" / example
            chosen, _ = init_config.choose(init_config.scan(directory))
            self.assertIsNone(init_config.proxied_application(
                directory, chosen, init_config.scan(directory)), example)

    def test_links_in_a_copied_directory_are_not_read(self):
        """A link inside a directory the Dockerfile copies may point outside
        the repository: init reads neither a linked file nor a linked
        directory's files."""
        outside = self.repo({"nginx.conf": "server { location /api/ { proxy_pass "
                                           "http://api:8000/; } }\n",
                             "conf/x.conf": "proxy_pass http://api:8000/;\n"})
        root = self.mono(nginx="server { listen 8443 ssl; }")
        server = root / "services/edge/Dockerfile"
        conf_dir = server.parent / "linked"
        conf_dir.mkdir()
        (conf_dir / "edge.conf").symlink_to(outside / "nginx.conf")
        (conf_dir / "sub").symlink_to(outside / "conf", target_is_directory=True)
        server.write_text(server.read_text() + "COPY linked/ /etc/nginx/conf.d/\n")
        copied = init_config._copied_files(server.read_text(), server.parent)
        self.assertFalse([p for p in copied if "linked" in p.parts], copied)
        self.assertIsNone(self.upstream_of(root))

    def test_a_build_outside_the_repository_is_ignored(self):
        compose = "services:\n  api:\n    build: ../elsewhere\n"
        self.assertIsNone(self.upstream_of(self.mono(compose=compose)))

    def test_two_proxied_services_give_no_upstream(self):
        nginx = ("server { location /api/ { proxy_pass http://api:8000/; }\n"
                 "location /admin/ { proxy_pass http://admin:7000/; } }")
        compose = COMPOSE + "  admin:\n    build: services/admin\n"
        up = self.upstream_of(self.mono(nginx=nginx, compose=compose,
                                        **{"services/admin/Dockerfile": "FROM busybox\n"}))
        self.assertIsNone(up)
        # The same service under two locations is not ambiguous.
        nginx = ("server { location /api/ { proxy_pass http://api:8000/; }\n"
                 "location /api2/ { proxy_pass http://api:8000/v2/; } }")
        self.assertEqual(self.upstream_of(self.mono(nginx=nginx)).host, "api")


if __name__ == "__main__":
    unittest.main()
