"""Tests for checks/compliance.py and compliance/frameworks.json."""

import copy
import fnmatch
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import cbom  # noqa: E402
import compliance  # noqa: E402
import evidence  # noqa: E402

MAPPING = compliance.load_mapping()
# A server-role run shaped like examples/policy-cnsa-good (require-group
# SecP384r1MLKEM1024, every check passing), built from the real check
# functions with recorded peer behaviour.
CNSA_RESULT = json.loads((ROOT / "tests" / "fixtures" / "result-policy-cnsa-good.json")
                         .read_text(encoding="utf-8"))
RUN = {"generated_at": "2026-12-17T15:00:00Z", "repository": "acme/web",
       "commit": "0123abcd" * 5, "run_url": "https://github.com/acme/web/actions/runs/42"}


def known_check_ids() -> set[str]:
    """Every check id an example produces, plus the ids only some runs have."""
    expected = json.loads((ROOT / "tests" / "expected.json").read_text(encoding="utf-8"))
    ids = {cid for name, ex in expected.items() if not name.startswith("_")
           for cid in ex.get("checks", {})}
    return ids | {"server.cert-fallback", "kat.harness"}


ALL_FRAMEWORKS = tuple(fw["id"] for fw in MAPPING["frameworks"])


def evaluate(result, frameworks=ALL_FRAMEWORKS, cbom=True):
    report = compliance.evaluate(result, MAPPING, list(frameworks), cbom)
    return {r["id"]: r for fw in report["frameworks"] for r in fw["requirements"]}


def with_check(result, check_id, **changes):
    result = copy.deepcopy(result)
    for c in result["checks"]:
        if c["id"] == check_id:
            probe = changes.pop("probe", {})
            c.update(changes)
            c["probe"].update(probe)
    return result


class MappingTest(unittest.TestCase):
    def test_references_are_consistent(self):
        frameworks = {fw["id"]: fw for fw in MAPPING["frameworks"]}
        docs = {d["id"]: fw["id"] for fw in MAPPING["frameworks"] for d in fw["documents"]}
        ids = [r["id"] for r in MAPPING["requirements"]]
        self.assertEqual(len(ids), len(set(ids)), "duplicate requirement ids")
        for r in MAPPING["requirements"]:
            with self.subTest(r["id"]):
                self.assertIn(r["framework"], frameworks)
                self.assertTrue(r["id"].startswith(r["framework"] + "."))
                self.assertEqual(docs.get(r["document"]), r["framework"],
                                 "document belongs to another framework")
                if not r["evidence"]:
                    self.assertTrue(r.get("not_covered"), "say why it is not covered")
                    self.assertNotIn("how_to_test", r)
                elif any(e["type"] != "context" for e in r["evidence"]):
                    self.assertTrue(r.get("how_to_test"))
        for fw in MAPPING["frameworks"]:
            self.assertTrue(any(r["framework"] == fw["id"] for r in MAPPING["requirements"]))
            for d in fw["documents"]:
                self.assertTrue(d["url"].startswith("https://"))

    def test_every_check_pattern_matches_a_real_check(self):
        # Renamed or removed checks must not leave requirements silently
        # without evidence.
        known = known_check_ids()
        for r in MAPPING["requirements"]:
            for e in r["evidence"]:
                for pattern in e.get("checks", []):
                    with self.subTest(requirement=r["id"], pattern=pattern):
                        self.assertTrue(any(fnmatch.fnmatchcase(c, pattern) for c in known))

    def test_docs_list_every_requirement(self):
        page = (ROOT / "docs" / "compliance.md").read_text(encoding="utf-8")
        for r in MAPPING["requirements"]:
            self.assertIn(f"| `{r['id']}` |", page)

    def test_aliases_are_unique(self):
        names = [n for fw in MAPPING["frameworks"] for n in [fw["id"], *fw.get("aliases", [])]]
        self.assertEqual(len(names), len(set(names)))

    def test_mapping_matches_its_schema(self):
        try:
            import jsonschema
        except ImportError:
            if os.environ.get("PQASSAY_REQUIRE_JSONSCHEMA"):
                raise
            self.skipTest("jsonschema not installed")
        schema = json.loads((ROOT / "schema" / "compliance-mapping.schema.json").read_text())
        jsonschema.Draft202012Validator(schema).validate(MAPPING)

    def test_fixture_matches_the_result_schema(self):
        sys.path.insert(0, str(ROOT / "tests"))
        import schema_check
        self.assertEqual(schema_check.validate(CNSA_RESULT), [])


class ResolveTest(unittest.TestCase):
    def test_ids_aliases_and_all(self):
        self.assertEqual(compliance.resolve_frameworks("omb, CNSA-2.0", MAPPING), ["cnsa2", "omb"])
        self.assertEqual(compliance.resolve_frameworks("all", MAPPING),
                         [fw["id"] for fw in MAPPING["frameworks"]])
        self.assertEqual(compliance.resolve_frameworks("", MAPPING), [])

    def test_unknown_name_suggests(self):
        with self.assertRaisesRegex(compliance.MappingError, "unknown.*'cnsa3'.*'cnsa'"):
            compliance.resolve_frameworks("cnsa3", MAPPING)


class EvaluateTest(unittest.TestCase):
    def test_cnsa_with_nist_curve_hybrid_is_partial(self):
        reqs = evaluate(CNSA_RESULT)
        kem = reqs["cnsa2.kem-mlkem1024"]
        self.assertEqual(kem["status"], compliance.PARTIAL)
        self.assertIn("SecP384r1MLKEM1024", kem["evidence"][0]["note"])
        self.assertIn("require-group: MLKEM1024", kem["how_to_test"])

    def test_cnsa_with_pure_mlkem1024_is_evidenced(self):
        result = copy.deepcopy(CNSA_RESULT)
        result["policy"]["server"]["require_group"] = "MLKEM1024"
        self.assertEqual(evaluate(result)["cnsa2.kem-mlkem1024"]["status"], compliance.EVIDENCED)

    def test_failed_policy_check_fails_the_requirement(self):
        result = with_check(CNSA_RESULT, "server.policy-group", status="fail",
                            probe={"group": "X25519MLKEM768"})
        result["policy"]["server"]["require_group"] = "MLKEM1024"
        reqs = evaluate(result)
        self.assertEqual(reqs["cnsa2.kem-mlkem1024"]["status"], compliance.FAILED)
        self.assertEqual(reqs["cnsa2.web-prefer-2025"]["status"], compliance.FAILED)

    def test_without_policy_the_cnsa_requirement_is_not_shown(self):
        result = copy.deepcopy(CNSA_RESULT)
        del result["policy"]
        result["checks"] = [c for c in result["checks"] if c["id"] != "server.policy-group"]
        kem = evaluate(result)["cnsa2.kem-mlkem1024"]
        self.assertEqual(kem["status"], compliance.NOT_SHOWN)
        self.assertEqual(kem["evidence"], [])
        self.assertIn("X25519MLKEM768", kem["how_to_test"])

    def test_old_results_carry_the_policy_group_in_the_probe(self):
        result = copy.deepcopy(CNSA_RESULT)
        del result["policy"]
        self.assertEqual(compliance.policy_group(result, "server"), "SecP384r1MLKEM1024")
        self.assertEqual(evaluate(result)["cnsa2.kem-mlkem1024"]["status"], compliance.PARTIAL)

    def test_uncoverable_requirements_say_so(self):
        reqs = evaluate(CNSA_RESULT)
        for rid in ("cnsa2.niap-validation",
                    "nist.fips140-validation", "omb.crypto-agility", "ietf.ssh-input-checks"):
            self.assertEqual(reqs[rid]["status"], compliance.NOT_COVERED, rid)
            self.assertTrue(reqs[rid]["not_covered"])

    def test_exclusive_checks_evidence_exclusive_use(self):
        ids = ("server.exclusive-interop", "server.exclusive-key-exchange",
               "server.exclusive-cipher-suite", "server.exclusive-signature",
               "server.exclusive-tls13")

        def run(failing=None):
            result = copy.deepcopy(CNSA_RESULT)
            result["checks"] = [{"id": cid, "title": cid, "summary": "s", "details": "",
                                 "status": "fail" if cid == failing else "pass",
                                 "probe": {"handshake_ok": cid == "server.exclusive-interop"}}
                                for cid in ids]
            return evaluate(result)
        reqs = run()
        for rid in ("cnsa2.web-exclusive-2033", "cnsa2.tls13", "cnsa2.tls-aes256",
                    "cnsa2.mldsa87", "cnsa2.kem-mlkem1024"):
            self.assertEqual(reqs[rid]["status"], compliance.EVIDENCED, rid)
        self.assertEqual(run("server.exclusive-tls13")["cnsa2.web-exclusive-2033"]["status"],
                         compliance.FAILED)
        # Without exclusive mode, the requirement is not shown.
        self.assertEqual(evaluate(CNSA_RESULT)["cnsa2.web-exclusive-2033"]["status"],
                         compliance.NOT_SHOWN)

    def test_passing_server_run(self):
        reqs = evaluate(CNSA_RESULT)
        expect = {
            "omb.tls13": compliance.EVIDENCED,
            "omb.pqc-key-establishment": compliance.EVIDENCED,
            "omb.downgrade-resistance": compliance.PARTIAL,
            "omb.cbom": compliance.PARTIAL,
            "omb.signatures-2031": compliance.NOT_SHOWN,
            "omb.legacy-identification": compliance.CONTEXT,
            "nist.encaps-key-check": compliance.EVIDENCED,
            "nist.keygen": compliance.NOT_SHOWN,
            "nist.parameter-strength": compliance.EVIDENCED,
            "nist.classical-sunset": compliance.CONTEXT,
            "ietf.tls-server-share-check": compliance.EVIDENCED,
            "ietf.tls-client-share-check": compliance.NOT_SHOWN,
            "ietf.ssh-mlkem-interop": compliance.NOT_SHOWN,
            "cnsa2.tls13": compliance.PARTIAL,
            "cnsa2.tls-aes256": compliance.PARTIAL,
            "cnsa2.mldsa87": compliance.NOT_SHOWN,
            "uk.no-fallback-in-use": compliance.EVIDENCED,
            "eu.hybrid": compliance.EVIDENCED,
        }
        self.assertEqual({k: reqs[k]["status"] for k in expect}, expect)

    def test_vendor_questions_on_a_passing_server_run(self):
        reqs = evaluate(CNSA_RESULT)
        expect = {
            "vendors.inventory": compliance.PARTIAL,
            "vendors.crypto-locations": compliance.CONTEXT,
            "vendors.classical-data-flows": compliance.PARTIAL,
            "vendors.stronger-settings": compliance.PARTIAL,
            "vendors.hybrid-to-pqc-only": compliance.PARTIAL,
            "vendors.algorithms": compliance.EVIDENCED,
            "vendors.production-ready": compliance.PARTIAL,
            "vendors.library-validation": compliance.PARTIAL,
            "vendors.key-and-certificate-sizes": compliance.NOT_SHOWN,
            "vendors.customer-enablement": compliance.PARTIAL,
            "vendors.classical-deprecation": compliance.CONTEXT,
            "vendors.firmware-pqc-signatures": compliance.NOT_COVERED,
            "vendors.governance": compliance.NOT_COVERED,
        }
        self.assertEqual({k: reqs[k]["status"] for k in expect}, expect)
        self.assertEqual(sum(r.startswith("vendors.") for r in reqs), 31)

    def test_vendor_questions_name_a_classical_flow(self):
        reqs = evaluate(with_check(CNSA_RESULT, "server.interop", status="fail"))
        self.assertEqual(reqs["vendors.classical-data-flows"]["status"], compliance.FAILED)
        # Context only: a failure is shown, never turned into a verdict.
        self.assertEqual(reqs["vendors.ready-by-2030"]["status"], compliance.CONTEXT)

    def test_vendor_questions_cite_phase_and_position(self):
        for r in MAPPING["requirements"]:
            if r["framework"] == "vendors":
                self.assertRegex(r["citation"], r"^[A-Z][A-Za-z ,-]+[a-z], question [1-8]$", r["id"])

    def test_failure_and_warning(self):
        failed = evaluate(with_check(CNSA_RESULT, "server.downgrade", status="fail"))
        self.assertEqual(failed["omb.pqc-key-establishment"]["status"], compliance.FAILED)
        self.assertEqual(failed["uk.no-fallback-in-use"]["status"], compliance.FAILED)
        warned = evaluate(with_check(CNSA_RESULT, "server.keyshare-preference", status="warn"))
        self.assertEqual(warned["omb.downgrade-resistance"]["status"], compliance.ATTENTION)

    def test_a_port_kept_classical_on_purpose_is_not_compliant_evidence(self):
        # classical-ports: server.other-ports passes, but the port is classical.
        result = copy.deepcopy(CNSA_RESULT)
        result["checks"].append({"id": "server.other-ports", "title": "t", "status": "pass",
                                 "summary": "Port 9443 keeps a classical key exchange on "
                                            "purpose.", "details": "",
                                 "probe": {"peer": "reference", "role": "server",
                                           "handshake_ok": True, "group": "X25519",
                                           "classical_on_purpose": ["9443"]}})
        reqs = evaluate(result)
        self.assertEqual(reqs["omb.downgrade-resistance"]["status"], compliance.ATTENTION)
        [row] = [r for e in reqs["omb.downgrade-resistance"]["evidence"] for r in e["results"]
                 if r["source"] == "server.other-ports"]
        self.assertEqual(row["status"], "warn")

    def test_context_never_fails(self):
        reqs = evaluate(with_check(CNSA_RESULT, "server.fallback", status="fail"))
        self.assertEqual(reqs["nist.classical-sunset"]["status"], compliance.CONTEXT)
        self.assertEqual(reqs["eu.testing"]["status"], compliance.FAILED)

    def test_observations_need_a_completed_handshake(self):
        signed = with_check(CNSA_RESULT, "server.downgrade", probe={"signature": "mldsa87"})
        reqs = evaluate(signed)
        self.assertEqual(reqs["cnsa2.mldsa87"]["status"], compliance.PARTIAL)
        self.assertEqual(reqs["omb.signatures-2031"]["status"], compliance.PARTIAL)
        rows = reqs["cnsa2.mldsa87"]["evidence"][0]["results"]
        self.assertEqual(rows[0]["observed"], "signature mldsa87")
        failed = with_check(signed, "server.downgrade", probe={"handshake_ok": False})
        self.assertEqual(evaluate(failed)["cnsa2.mldsa87"]["status"], compliance.NOT_SHOWN)

    def test_policy_signature_check_evidences_mldsa87(self):
        def run(status, required="mldsa87"):
            result = copy.deepcopy(CNSA_RESULT)
            result.setdefault("policy", {}).setdefault("server", {})["require_signature"] = required
            result["checks"].append({
                "id": "server.policy-signature", "title": f"Server: Policy signature {required}",
                "status": status, "summary": "s", "details": "",
                "probe": {"handshake_ok": True, "signature": required}})
            return evaluate(result)["cnsa2.mldsa87"]["status"]
        self.assertEqual(run("pass"), compliance.EVIDENCED)
        self.assertEqual(run("fail"), compliance.FAILED)
        # A policy for another parameter set says nothing about ML-DSA-87.
        self.assertEqual(run("pass", "mldsa65"), compliance.NOT_SHOWN)

    def test_mldsa65_is_not_cnsa(self):
        reqs = evaluate(with_check(CNSA_RESULT, "server.downgrade",
                                   probe={"signature": "mldsa65"}))
        self.assertEqual(reqs["cnsa2.mldsa87"]["status"], compliance.NOT_SHOWN)
        self.assertEqual(reqs["omb.signatures-2031"]["status"], compliance.PARTIAL)

    def with_chain(self, result=CNSA_RESULT, status="warn"):
        result = copy.deepcopy(result)
        result["checks"].append({
            "id": "server.certificate-chain", "title": "Server: Certificate chain",
            "status": status, "summary": "#2 (CA, CN=Issuing CA) is a CA with an ECDSA P-256 key.",
            "details": "", "probe": {"handshake_ok": True, "signature": "ecdsa_secp256r1_sha256"}})
        return result

    def test_certificate_chain_is_context_for_signature_requirements(self):
        reqs = evaluate(self.with_chain())
        for rid in ("cnsa2.mldsa87", "omb.signatures-2031"):
            # A chain warning (Chrome's P-256 CA distrust) is no verdict on
            # the signature migration, and the chain alone evidences nothing.
            self.assertEqual(reqs[rid]["status"], compliance.NOT_SHOWN, rid)
            rows = [r for e in reqs[rid]["evidence"] if e["type"] == "context"
                    for r in e["results"]]
            self.assertEqual([r["source"] for r in rows], ["server.certificate-chain"], rid)
            self.assertTrue(reqs[rid]["how_to_test"], rid)
        signed = with_check(self.with_chain(status="fail"), "server.downgrade",
                            probe={"signature": "mldsa87"})
        self.assertEqual(evaluate(signed)["cnsa2.mldsa87"]["status"], compliance.PARTIAL)

    def test_cipher_suite_check_evidences_the_cnsa_cipher(self):
        def run(status):
            result = copy.deepcopy(CNSA_RESULT)
            result["checks"].append({
                "id": "server.cipher-suite", "title": "Server: Selects TLS_AES_256_GCM_SHA384",
                "status": status, "summary": "s", "details": "",
                "probe": {"handshake_ok": True, "cipher": "TLS_AES_256_GCM_SHA384"}})
            return evaluate(result)["cnsa2.tls-aes256"]["status"]
        self.assertEqual(run("pass"), compliance.EVIDENCED)
        self.assertEqual(run("fail"), compliance.FAILED)

    def test_client_cipher_suite_check_evidences_the_cnsa_cipher(self):
        def run(status):
            result = copy.deepcopy(CNSA_RESULT)
            result["checks"].append({
                "id": "client.cipher-suite", "title": "Client: Connects with TLS_AES_256_GCM_SHA384",
                "status": status, "summary": "s", "details": "",
                "probe": {"handshake_ok": status == "pass", "role": "client"}})
            return evaluate(result)["cnsa2.tls-aes256"]["status"]
        self.assertEqual(run("pass"), compliance.EVIDENCED)
        self.assertEqual(run("fail"), compliance.FAILED)

    def test_profile_is_a_run_fact(self):
        result = dict(CNSA_RESULT, profile="cnsa2")
        report = compliance.evaluate(result, MAPPING, ["cnsa2"], True)
        self.assertEqual(report["run_profile"], "cnsa2")
        text = compliance.render_markdown(report, RUN)
        self.assertIn("| Profile | profile: cnsa2 in pqassay.yml;", text)
        hostile = compliance.evaluate(dict(CNSA_RESULT, profile="<b>x|y</b>"), MAPPING,
                                      ["cnsa2"], True)
        self.assertEqual(hostile["run_profile"], "bxyb")
        plain = compliance.evaluate(CNSA_RESULT, MAPPING, ["cnsa2"], True)
        self.assertNotIn("run_profile", plain)
        self.assertNotIn("| Profile |", compliance.render_markdown(plain, RUN))

    def test_no_cbom_no_inventory_evidence(self):
        self.assertEqual(evaluate(CNSA_RESULT, cbom=False)["omb.cbom"]["status"],
                         compliance.NOT_SHOWN)

    def test_ssh_sntrup_is_not_a_nist_algorithm(self):
        def ssh(cid, group):
            return {"id": cid, "title": cid, "status": "pass", "summary": "ok", "details": "",
                    "probe": {"peer": "openssh-10", "role": "ssh-server", "handshake_ok": True,
                              "group": group}}
        result = {"overall": "pass", "scope": "SSH", "checks": [
            ssh("ssh-server.downgrade", "sntrup761x25519-sha512")]}
        reqs = evaluate(result)
        self.assertEqual(reqs["omb.pqc-key-establishment"]["status"], compliance.NOT_SHOWN)
        self.assertEqual(reqs["nist.parameter-strength"]["status"], compliance.NOT_SHOWN)
        result["checks"] = [ssh("ssh-server.downgrade", "mlkem768x25519-sha256"),
                            ssh("ssh-server.interop", "mlkem768x25519-sha256")]
        reqs = evaluate(result)
        self.assertEqual(reqs["omb.pqc-key-establishment"]["status"], compliance.EVIDENCED)
        self.assertEqual(reqs["ietf.ssh-mlkem-interop"]["status"], compliance.EVIDENCED)
        self.assertEqual(reqs["eu.hybrid"]["status"], compliance.EVIDENCED)

    def test_error_run_evidences_nothing(self):
        report = compliance.evaluate({"overall": "error", "scope": "MVP 0", "checks": []},
                                     MAPPING, ["omb"], True)
        statuses = {r["status"] for fw in report["frameworks"] for r in fw["requirements"]}
        self.assertLessEqual(statuses, {compliance.NOT_SHOWN, compliance.NOT_COVERED})
        self.assertIn("No requirement is evidenced", compliance.render_markdown(report, {}))

    def test_only_selected_frameworks(self):
        report = compliance.evaluate(CNSA_RESULT, MAPPING, ["omb"], True)
        self.assertEqual([fw["id"] for fw in report["frameworks"]], ["omb"])
        self.assertEqual(list(report["documents"]), ["omb-m-26-15"])


class RenderTest(unittest.TestCase):
    def report(self, result=CNSA_RESULT):
        return compliance.evaluate(result, MAPPING, list(ALL_FRAMEWORKS), True)

    def test_markdown_has_every_requirement_sources_and_limits(self):
        text = compliance.render_markdown(self.report(), RUN)
        for r in MAPPING["requirements"]:
            self.assertIn(f"`{r['id']}`", text)
        self.assertIn("## What this report does not prove", text)
        self.assertIn("not a certification", text)
        self.assertIn("M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf", text)
        self.assertIn("| Commit | " + "0123abcd" * 5 + " |", text)

    def test_a_source_checked_later_gives_its_date(self):
        text = compliance.render_markdown(self.report(), RUN)
        self.assertIn("Citations checked on 2026-12-20.", text)
        self.assertIn("on 2026-12-17, or on the date given with the source.", text)
        only_omb = compliance.evaluate(CNSA_RESULT, MAPPING, ["omb"], True)
        text = compliance.render_markdown(only_omb, RUN)
        self.assertNotIn("Citations checked on", text)
        self.assertIn("documents on 2026-12-17.", text)
        self.assertIn("| Mapping | version 1, sources verified 2026-12-17, 2026-12-20 |",
                      compliance.render_markdown(self.report(), RUN))
        only_vendors = compliance.evaluate(CNSA_RESULT, MAPPING, ["vendors"], True)
        text = compliance.render_markdown(only_vendors, RUN)
        self.assertIn("documents on 2026-12-20.", text)
        self.assertIn("| Mapping | version 1, sources verified 2026-12-20 |", text)
        html_text = compliance.render_html(self.report(), RUN)
        self.assertIn("Citations checked on 2026-12-20.", html_text)

    def test_hostile_text_is_escaped(self):
        result = with_check(CNSA_RESULT, "server.downgrade",
                            summary="<script>alert(1)</script> | x",
                            probe={"signature": "mldsa87<img src=x>"})
        run = dict(RUN, repository="<b>acme</b>", run_url="javascript:alert(1)")
        report = self.report(result)
        page = compliance.render_html(report, run)
        self.assertNotIn("<script>", page)
        self.assertNotIn("<b>acme", page)
        self.assertNotIn('href="javascript', page)
        self.assertNotIn("<img", page)
        md = compliance.render_markdown(report, run)
        self.assertNotIn("<img", md)
        rows = [r for fw in report["frameworks"] for r in fw["requirements"]
                if r["id"] == "omb.signatures-2031"][0]["evidence"][0]["results"]
        self.assertEqual(rows[0]["observed"], "signature mldsa87imgsrcx")

    def test_html_is_self_contained(self):
        page = compliance.render_html(self.report(), RUN)
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertNotIn("<script", page)
        self.assertNotIn("<link", page)
        self.assertNotIn("src=", page)
        self.assertIn('<a href="https://github.com/acme/web/actions/runs/42">', page)

    @unittest.skipUnless(compliance.find_chrome(), "no Chrome or Chromium installed")
    def test_pdf(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "compliance.html"
            html_path.write_text(compliance.render_html(self.report(), RUN), encoding="utf-8")
            ok, message = compliance.render_pdf(html_path, Path(tmp) / "compliance.pdf")
            self.assertTrue(ok, message)
            self.assertEqual((Path(tmp) / "compliance.pdf").read_bytes()[:5], b"%PDF-")

    def test_pdf_without_chrome_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_path, pdf_path = Path(tmp) / "x.html", Path(tmp) / "x.pdf"
            html_path.write_text("<!DOCTYPE html><p>x</p>", encoding="utf-8")
            with unittest.mock.patch.object(compliance, "find_chrome", return_value=None):
                ok, message = compliance.render_pdf(html_path, pdf_path)
            self.assertFalse(ok)
            self.assertIn("no Chrome", message)
            ok, message = compliance.render_pdf(html_path, pdf_path,
                                                chrome="/nonexistent/chrome")
            self.assertFalse(ok)
            self.assertFalse(pdf_path.exists())


class PackTest(unittest.TestCase):
    def test_evidence_pack_includes_and_hashes_the_report(self):
        env = {"GITHUB_REPOSITORY": "acme/web", "GITHUB_SHA": "0123abcd" * 5}
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            evidence.write_pack(d, CNSA_RESULT, "report", cbom.build_cbom(CNSA_RESULT, "acme"),
                                env, datetime(2026, 12, 17, tzinfo=timezone.utc),
                                compliance_frameworks=["cnsa2", "omb"])
            sums = dict(reversed(line.split("  ")) for line in
                        (d / "SHA256SUMS").read_text().splitlines())
            for name in compliance.REPORT_FILES:
                self.assertIn(name, sums)
                self.assertEqual(sums[name], hashlib.sha256((d / name).read_bytes()).hexdigest())
            self.assertIn("## Compliance report", (d / "evidence.md").read_text())
            data = json.loads((d / "compliance.json").read_text())
            self.assertEqual([fw["id"] for fw in data["frameworks"]], ["cnsa2", "omb"])
            self.assertIn("| Commit | " + "0123abcd" * 5, (d / "compliance.md").read_text())

    def test_pack_without_compliance_is_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence.write_pack(Path(tmp), CNSA_RESULT, "report", None, {})
            self.assertFalse((Path(tmp) / "compliance.md").exists())
            self.assertNotIn("Compliance report", (Path(tmp) / "evidence.md").read_text())


class CliTest(unittest.TestCase):
    def test_standalone_render(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = Path(tmp) / "result.json"
            res.write_text(json.dumps(CNSA_RESULT))
            out = Path(tmp) / "out"
            proc = subprocess.run([sys.executable, str(ROOT / "checks" / "compliance.py"),
                                   "--result", str(res), "--frameworks", "nist",
                                   "--out", str(out)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(sorted(p.name for p in out.iterdir()),
                             sorted(compliance.REPORT_FILES))

    def test_unknown_framework_is_a_configuration_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            proc = subprocess.run(
                [sys.executable, str(ROOT / "checks" / "pqassay.py"),
                 "--config", str(ROOT / "examples" / "good-migration" / "pqassay.yml"),
                 "--compliance", "cnsa3", "--evidence-out", str(out / "ev"),
                 "--json-out", str(out / "result.json"), "--no-build", "--no-pull",
                 "--app-image", "pqassay-test/never-used"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            result = json.loads((out / "result.json").read_text())
            self.assertEqual(result["overall"], "error")
            self.assertIn("unknown compliance framework 'cnsa3'", result["error"])

    def test_compliance_needs_the_evidence_pack(self):
        proc = subprocess.run([sys.executable, str(ROOT / "checks" / "pqassay.py"),
                               "--compliance", "all"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--compliance needs --evidence-out", proc.stderr)


if __name__ == "__main__":
    unittest.main()
