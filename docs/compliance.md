# Compliance report

The evidence pack ([usage](usage.md#evidence-pack)) records what one run
tested. The compliance report adds the question an assessor asks next: which
requirements of the guidance we follow does this evidence support, which
does it show failing, and which does pqassay not speak to at all?

```yaml
      - uses: roei10101/pqassay@main   # or a release tag
        with:
          evidence: "true"
          compliance: cnsa2,omb        # or all
```

The report is part of the evidence pack and its `SHA256SUMS`:

| File | Content |
| --- | --- |
| `compliance.md` | The report as Markdown |
| `compliance.html` | The same, self-contained and printable (no scripts, no outside requests) |
| `compliance.pdf` | The HTML printed with headless Chrome, which GitHub's Ubuntu runners have; left out where no Chrome or Chromium is installed (`compliance-pdf: "false"` skips it) |
| `compliance.json` | Every requirement with its status and the results behind it |

Locally, from any `result.json` (for example one downloaded from an
evidence artifact):

```sh
python3 checks/compliance.py --result result.json --frameworks all --out report/ \
    --run run.json --cbom --pdf
```

or as part of a run: `python3 checks/pqassay.py --evidence-out evidence/ --compliance all --compliance-pdf`.

## Frameworks

| Id (aliases) | Documents | Applies to |
| --- | --- | --- |
| `cnsa2` (`cnsa`, `cnsa-2.0`) | NSA CNSA 2.0 FAQ (v2.0, April 2024); CNSA 2.0 TLS 1.3 profile, draft-becker-cnsa2-tls-profile-06 (October 2026, no IETF consensus) | National security systems and their suppliers |
| `omb` (`omb-m-26-15`, `m-26-15`) | OMB M-26-15, Execution of the Migration to Post-Quantum Cryptography (June 24, 2026) | US federal agencies (not national security systems), and their vendors through procurement |
| `nist` (`fips203`, `nist-ir-8547`, `sp800-227`) | FIPS 203; SP 800-227 (September 2025); NIST IR 8547 (October 2026) | US federal systems and FIPS 140-3 modules; the ML-KEM reference everywhere |
| `ietf` (`rfc`, `rfc10024`, `rfc10042`) | RFC 10024 (TLS 1.3 hybrids, August 2026); RFC 10042 (SSH hybrids, August 2026) | Anyone implementing these key exchanges |
| `eu` (`eu-roadmap`, `nis`) | NIS Cooperation Group, Coordinated Implementation Roadmap for the Transition to PQC, v1.1 (June 2025) | EU Member States and operators of high- and medium-risk use cases |
| `uk` (`ncsc`, `uk-ncsc`) | NCSC, Timelines for migration to post-quantum cryptography (March 2025) | UK organisations, in particular critical national infrastructure |
| `vendors` (`vendor-questions`, `pq-vendor-questions`) *(unreleased)* | ASD's ACSC with CISA and NSA, Post-quantum questions to ask your vendors (November 2026 update) | Vendors answering customers' procurement and assurance questions |

### Answering the vendor questions

*(unreleased)* `vendors` maps the 31 questions of *Post-quantum questions to
ask your vendors* (ASD's ACSC with CISA and NSA, updated November 2026) to
what a run shows. The questions are for buyers to ask in procurement,
contract renewals and vendor assurance, so a vendor can attach the report to
its answers. A run gives evidence for the technical questions (the CBOM,
which flows are still classical, the algorithms negotiated, interoperability
with independent implementations, known-answer tests, handshake size) and
says which questions need other evidence: hardware and firmware, risk
assessments, governance, licensing and communication. The web version does
not number the questions, so the report cites the phase and the position of
the question within it, for example "Implement post-quantum cryptographic
algorithms, question 3".

## Statuses

| Status | Meaning |
| --- | --- |
| Failed | A check that evidences the requirement failed |
| Needs attention | A check that evidences the requirement gave a warning |
| Evidenced | Checks or observations of this run directly support the requirement |
| Partly evidenced | The run supports part of the requirement; the note says which part |
| Context only | Results relevant to the requirement, without a verdict (for example classical fallback next to NIST's 2030/2035 deprecation dates) |
| Not shown by this run | pqassay can test this, but this run did not; the report says what to configure |
| Not covered by pqassay | Outside what pqassay can test (certification, agility, exclusive-mode CNSA); the report says why |

Every report ends with what it does not prove: it is not a certification
or attestation, the mapping is pqassay's reading of the documents, and the
statuses apply to the application as built from the recorded commit, in the
tested roles, against the listed peers.

## How a requirement gets its status

[`compliance/frameworks.json`](../compliance/frameworks.json) (schema:
[`schema/compliance-mapping.schema.json`](../schema/compliance-mapping.schema.json))
lists each requirement with a citation and its evidence:

- `check`: the status of the named checks. A failed check fails the
  requirement. `policy_group` limits it to runs whose `require-group` is one
  of the listed groups, `match` to checks whose probe has a given value.
- `observation`: a value seen in a completed handshake (negotiated group,
  protocol, cipher suite, handshake signature). For example, ML-DSA-87 is
  evidenced only when the server actually signed with it.
- `artifact`: a file of the evidence pack (the CBOM).
- `context`: results shown next to the requirement, never a verdict. A
  requirement that also has other evidence stays "Not shown" when a run
  produced only its context, such as the certificate chain check next to
  the ML-DSA signature requirements.

`direct` evidence makes a requirement "Evidenced", `partial` evidence only
"Partly evidenced". Mappings that need interpretation say why in their note.
Two that matter:

- **CNSA 2.0 needs ML-KEM-1024.** `X25519MLKEM768` (ML-KEM-768, category 3)
  does not meet it. Set `profile: cnsa2` (or `require-group: MLKEM1024`)
  for direct evidence; `SecP384r1MLKEM1024` counts only as partial, because
  the CNSA 2.0 FAQ does not require hybrids and the CNSA TLS profile names
  only ML-KEM-1024. The report lists the run's profile with the other facts
  about the run.
- **Exclusive CNSA 2.0 (2033) needs its own profile.** The classic fallback checks
  require that clients without post-quantum support still connect, which an
  exclusive CNSA 2.0 server must refuse. `profile: cnsa2-exclusive` replaces
  them with checks that a CNSA 2.0 client connects and every other client is
  refused (server role and endpoints), or that the application connects to
  a CNSA 2.0-only server and offers nothing else (client role), and
  evidences `cnsa2.web-exclusive-2033`.

`sntrup761x25519` is post-quantum but not a NIST algorithm, so SSH runs
that negotiate it do not evidence the OMB and NIST requirements.

## All requirements

Coverage is the strongest evidence a run can give: `direct`, `partial`,
`context`, or `not covered` (with the reason).

| Requirement | Source | Coverage | Evidence |
| --- | --- | --- | --- |
| `cnsa2.kem-mlkem1024` | CNSA 2.0 FAQ, CNSA 2.0 algorithm table (p. 3) | direct | `client.policy-group`, `kat.mlkem1024-decaps`, `kat.mlkem1024-encaps`, `kat.mlkem1024-keygen`, `server.exclusive-interop`, `server.policy-group` |
| `cnsa2.web-prefer-2025` | CNSA 2.0 FAQ, Timeframe for web browsers/servers and cloud services (p. 10) | direct | `client.policy-group`, `server.policy-group` |
| `cnsa2.web-exclusive-2033` | CNSA 2.0 FAQ, Timeframe for web browsers/servers and cloud services (p. 10); CNSA TLS profile section 7.2.1 | direct | `client.exclusive-cipher-suite`, `client.exclusive-interop`, `client.exclusive-key-exchange`, `client.exclusive-signature`, `client.exclusive-tls13`, `server.exclusive-cipher-suite`, `server.exclusive-interop`, `server.exclusive-key-exchange`, `server.exclusive-signature`, `server.exclusive-tls13` |
| `cnsa2.tls13` | CNSA 2.0 TLS profile (draft-06), Section 6 | direct | `client.exclusive-tls13`, `client.policy-group`, `server.exclusive-tls13`, `server.policy-group` |
| `cnsa2.tls-aes256` | CNSA 2.0 TLS profile (draft-06), Section 7.1 | direct | `client.cipher-suite`, `server.cipher-suite`, `server.exclusive-cipher-suite`, `server.exclusive-interop`, `server.policy-group` |
| `cnsa2.mldsa87` | CNSA 2.0 FAQ, CNSA 2.0 algorithm table (p. 3); CNSA TLS profile section 8 | direct | `client.policy-signature`, `server.certificate-chain` (context), `server.downgrade`, `server.exclusive-interop`, `server.exclusive-signature`, `server.policy-signature` |
| `cnsa2.no-psk-ke` | CNSA 2.0 TLS profile (draft-06), Sections 9 and 10 | partial | `client.exclusive-resumption`, `client.psk-modes`, `server.exclusive-resumption`, `server.session-keys` |
| `cnsa2.niap-validation` | CNSA 2.0 FAQ, Validation questions (pp. 4, 15-16) | not covered | Product certification (NIAP, CMVP/FIPS 140-3) is done by accredited labs. pqassay produces engineering evidence, not certification. |
| `omb.tls13` | OMB M-26-15, Appendix A, section 4 | direct | `client.downgrade`, `client.fallback`, `client.interop`, `server.downgrade`, `server.fallback`, `server.interop` |
| `omb.pqc-key-establishment` | OMB M-26-15, Section 3.D (Phase 3, 2028-2030); Appendix A, sections 4 and 7 | direct | `client.downgrade`, `client.interop`, `server.downgrade`, `server.interop`, `ssh-client.downgrade`, `ssh-client.interop`, `ssh-server.downgrade`, `ssh-server.interop` |
| `omb.nist-algorithms` | OMB M-26-15, Appendix A, section 1 | direct | `client.interop`, `kat.mlkem1024-*`, `kat.mlkem512-*`, `kat.mlkem768-*`, `server.interop`, `ssh-client.interop`, `ssh-server.interop` |
| `omb.downgrade-resistance` | OMB M-26-15, Appendix A, section 5 | partial | `client.downgrade`, `client.no-classical-retry`, `client.peer.*-default`, `server.downgrade`, `server.keyshare-preference`, `server.peer.*-default`, `ssh-client.downgrade`, `ssh-client.peer.*`, `ssh-server.downgrade`, `ssh-server.ntru-clients`, `ssh-server.peer.*` |
| `omb.cbom` | OMB M-26-15, Appendix A, section 6 | partial | `cbom.json` |
| `omb.signatures-2031` | OMB M-26-15, Section 3.D (Phase 4, 2031) | partial | `server.cert-fallback`, `server.certificate-chain` (context), `server.downgrade` |
| `omb.crypto-agility` | OMB M-26-15, Section 3.D (Phases 3 and 4); Appendix A, section 5 | not covered | Agility is a property of the design and the operations process. pqassay shows one configuration at one commit; running it on every pull request shows that later changes keep the migration working, which supports an agility programme but does not prove it. |
| `omb.legacy-identification` | OMB M-26-15, Section 3.C.3 | context | `client.fallback`, `client.peer.*-classical`, `client.peer.java21-default`, `server.fallback`, `server.peer.*-classical`, `server.peer.java21-default`, `ssh-client.fallback`, `ssh-client.peer.*-2020`, `ssh-client.peer.go-classical`, `ssh-client.peer.libssh-0.11`, `ssh-server.fallback`, `ssh-server.peer.*-2020`, `ssh-server.peer.go-classical`, `ssh-server.peer.libssh-0.11` |
| `nist.encaps-key-check` | FIPS 203, FIPS 203 section 7.2 (encapsulation key check); SP 800-227 section 3.2 | direct | `kat.mlkem1024-encaps`, `kat.mlkem512-encaps`, `kat.mlkem768-encaps`, `server.hybrid-share-validation` |
| `nist.decaps-input-check` | FIPS 203, FIPS 203 section 7.3 (decapsulation input check) and section 6.3 (implicit rejection) | direct | `client.hybrid-share-validation`, `kat.mlkem1024-decaps`, `kat.mlkem512-decaps`, `kat.mlkem768-decaps` |
| `nist.keygen` | FIPS 203, FIPS 203 sections 6.1 and 7.1 (ML-KEM.KeyGen) | direct | `kat.mlkem1024-keygen`, `kat.mlkem512-keygen`, `kat.mlkem768-keygen` |
| `nist.parameter-strength` | NIST IR 8547, NIST IR 8547 section 4.1.2, Table 5; SP 800-227 section 3.1 | direct | `client.downgrade`, `client.interop`, `client.policy-group`, `server.downgrade`, `server.interop`, `server.policy-group`, `ssh-client.downgrade`, `ssh-client.interop`, `ssh-server.downgrade`, `ssh-server.interop` |
| `nist.hybrid-combiner` | NIST IR 8547, NIST IR 8547 section 3.2.1; SP 800-227 section 4.6.2 | partial | `client.interop`, `server.interop`, `ssh-client.interop`, `ssh-server.interop` |
| `nist.ephemeral-keys` | SP 800-227, SP 800-227 section 4.2 | partial | `client.key-shares`, `server.session-keys` |
| `nist.classical-sunset` | NIST IR 8547, NIST IR 8547 section 4.1.2, Table 4 | context | `client.fallback`, `server.fallback`, `ssh-client.fallback`, `ssh-server.fallback` |
| `nist.fips140-validation` | NIST IR 8547, NIST IR 8547 section 4.1.2 | not covered | Module validation is done by accredited labs under CMVP. pqassay neither performs nor checks it. |
| `ietf.tls-hybrid-interop` | RFC 10024, RFC 10024 sections 4 and 7.1 | direct | `client.interop`, `client.peer.*-default`, `server.interop`, `server.peer.*-default`, `server.peer.go-split-clienthello` |
| `ietf.tls-server-share-check` | RFC 10024, RFC 10024 section 4.2 | direct | `server.hybrid-share-validation` |
| `ietf.tls-client-share-check` | RFC 10024, RFC 10024 sections 4.2 and 4.3 | direct | `client.hybrid-share-validation`, `client.no-classical-retry` |
| `ietf.ssh-mlkem-interop` | RFC 10042, RFC 10042 sections 2.3.3 and 2.4 | direct | `ssh-client.interop`, `ssh-client.peer.*-default`, `ssh-client.peer.dropbear-2025`, `ssh-client.peer.libssh-0.12`, `ssh-server.interop`, `ssh-server.peer.*-default`, `ssh-server.peer.dropbear-2025`, `ssh-server.peer.libssh-0.12`, `ssh-server.peer.putty-0.83` |
| `ietf.ssh-input-checks` | RFC 10042, RFC 10042 section 2.1 | not covered | pqassay sends no malformed SSH key exchange messages yet; it checks this only for TLS. |
| `eu.high-risk-2030` | EU PQC roadmap v1.1, Section 4.1, milestone 2 | partial | `client.downgrade`, `client.interop`, `server.downgrade`, `server.interop`, `ssh-client.interop`, `ssh-server.interop` |
| `eu.hybrid` | EU PQC roadmap v1.1, Section 4.1 | direct | `client.downgrade`, `client.interop`, `client.policy-group`, `server.downgrade`, `server.interop`, `server.policy-group`, `ssh-client.downgrade`, `ssh-client.interop`, `ssh-server.downgrade`, `ssh-server.interop` |
| `eu.testing` | EU PQC roadmap v1.1, Section 4.2 (milestone 1) | partial | `client.fallback`, `client.peer.*`, `server.fallback`, `server.peer.*`, `ssh-client.fallback`, `ssh-client.peer.*`, `ssh-server.fallback`, `ssh-server.peer.*` |
| `eu.inventory` | EU PQC roadmap v1.1, Section 6.2 | partial | `cbom.json` |
| `uk.no-fallback-in-use` | NCSC PQC timelines, Planning your PQC migration: Executing your migration plan | direct | `client.downgrade`, `client.peer.*-default`, `server.downgrade`, `server.keyshare-preference`, `server.peer.*-default`, `ssh-client.downgrade`, `ssh-server.downgrade`, `ssh-server.ntru-clients` |
| `uk.interop-testing` | NCSC PQC timelines, Planning your PQC migration: Executing your migration plan | partial | `client.fallback`, `client.peer.*`, `server.fallback`, `server.peer.*`, `ssh-client.fallback`, `ssh-client.peer.*`, `ssh-server.fallback`, `ssh-server.peer.*` |
| `uk.migration-2035` | NCSC PQC timelines, Executive summary: key milestones; Timelines for PQC migration | context | `client.interop`, `server.interop`, `ssh-client.interop`, `ssh-server.interop` |
| `vendors.inventory` | PQ vendor questions, Locate and inventory cryptographic dependencies, question 1 | partial | `cbom.json` |
| `vendors.crypto-locations` | PQ vendor questions, Locate and inventory cryptographic dependencies, question 2 | context | `client.interop`, `server.interop`, `ssh-client.interop`, `ssh-server.interop` |
| `vendors.hardcoded-crypto` | PQ vendor questions, Locate and inventory cryptographic dependencies, question 3 | not covered | Whether algorithms are hardcoded is a property of the source code and hardware; a run shows the behaviour of one build, not whether it could be changed. |
| `vendors.third-party-crypto` | PQ vendor questions, Locate and inventory cryptographic dependencies, question 4 | not covered | pqassay names the system OpenSSL of a TLS application image when it predates post-quantum key exchange, but does not list the cryptographic libraries a product bundles; a software bill of materials is the evidence for this question. |
| `vendors.crypto-updates` | PQ vendor questions, Locate and inventory cryptographic dependencies, question 5 | not covered | How updates reach customers is a release process. Running pqassay on every pull request shows that each change keeps post-quantum key exchange working, not how customers receive it. |
| `vendors.hardware-roots-of-trust` | PQ vendor questions, Locate and inventory cryptographic dependencies, question 6 | not covered | Hardware and firmware are outside pqassay, which tests the network protocols of software running in containers. |
| `vendors.firmware-authenticity` | PQ vendor questions, Locate and inventory cryptographic dependencies, question 7 | not covered | Hardware and firmware are outside pqassay, which tests the network protocols of software running in containers. |
| `vendors.firmware-pqc-signatures` | PQ vendor questions, Locate and inventory cryptographic dependencies, question 8 | not covered | Hardware and firmware are outside pqassay, which tests the network protocols of software running in containers. |
| `vendors.classical-data-flows` | PQ vendor questions, Assess risk to individual systems, question 1 | partial | `client.downgrade`, `client.interop`, `server.downgrade`, `server.interop`, `server.proxy-upstream-group`, `ssh-client.downgrade`, `ssh-client.interop`, `ssh-server.downgrade`, `ssh-server.interop` |
| `vendors.data-lifespan` | PQ vendor questions, Assess risk to individual systems, question 2 | not covered | An organisational matter for the vendor; one application's test run cannot evidence it. |
| `vendors.crqc-risk-assessment` | PQ vendor questions, Assess risk to individual systems, question 3 | not covered | An organisational matter for the vendor; one application's test run cannot evidence it. |
| `vendors.separate-risks` | PQ vendor questions, Assess risk to individual systems, question 4 | context | `client.interop`, `client.policy-signature`, `server.certificate-chain`, `server.interop`, `server.policy-signature` |
| `vendors.stronger-settings` | PQ vendor questions, Assess risk to individual systems, question 5 | partial | `client.policy-group`, `server.policy-group` |
| `vendors.authentication-mechanisms` | PQ vendor questions, Assess risk to individual systems, question 6 | partial | `client.policy-signature`, `server.certificate-chain` (context), `server.downgrade`, `server.policy-signature` |
| `vendors.ready-by-2030` | PQ vendor questions, Triage and prioritise systems for PQC transition, question 1 | context | `client.interop`, `server.interop`, `ssh-client.interop`, `ssh-server.interop` |
| `vendors.hardware-replacement` | PQ vendor questions, Triage and prioritise systems for PQC transition, question 2 | not covered | Hardware and firmware are outside pqassay, which tests the network protocols of software running in containers. |
| `vendors.hybrid-to-pqc-only` | PQ vendor questions, Triage and prioritise systems for PQC transition, question 3 | partial | `client.downgrade`, `client.interop`, `client.policy-group`, `server.downgrade`, `server.interop`, `server.policy-group` |
| `vendors.risk-based-priorities` | PQ vendor questions, Triage and prioritise systems for PQC transition, question 4 | not covered | An organisational matter for the vendor; one application's test run cannot evidence it. |
| `vendors.governance` | PQ vendor questions, Triage and prioritise systems for PQC transition, question 5 | not covered | An organisational matter for the vendor; one application's test run cannot evidence it. |
| `vendors.algorithms` | PQ vendor questions, Implement post-quantum cryptographic algorithms, question 1 | direct | `client.downgrade`, `client.interop`, `client.policy-group`, `server.downgrade`, `server.interop`, `server.policy-group`, `ssh-client.downgrade`, `ssh-client.interop`, `ssh-server.downgrade`, `ssh-server.interop`, `cbom.json` |
| `vendors.production-ready` | PQ vendor questions, Implement post-quantum cryptographic algorithms, question 2 | partial | `client.fallback`, `client.peer.*`, `server.fallback`, `server.peer.*`, `ssh-client.fallback`, `ssh-client.peer.*`, `ssh-server.fallback`, `ssh-server.peer.*` |
| `vendors.library-validation` | PQ vendor questions, Implement post-quantum cryptographic algorithms, question 3 | partial | `client.hybrid-share-validation`, `kat.*`, `server.hybrid-share-validation` |
| `vendors.key-and-certificate-sizes` | PQ vendor questions, Implement post-quantum cryptographic algorithms, question 4 | partial | `server.certificate-chain` (context), `server.performance` |
| `vendors.customer-enablement` | PQ vendor questions, Implement post-quantum cryptographic algorithms, question 5 | partial | `client.fallback`, `client.peer.*`, `server.fallback`, `server.peer.*`, `ssh-client.fallback`, `ssh-client.peer.*`, `ssh-server.fallback`, `ssh-server.peer.*` |
| `vendors.base-licensing` | PQ vendor questions, Implement post-quantum cryptographic algorithms, question 6 | not covered | A commercial matter for the vendor. |
| `vendors.change-notification` | PQ vendor questions, Communicate with vendors and educate relevant stakeholders, question 1 | not covered | Customer communication is a vendor process. A pqassay report on each pull request can be cited in release notes, but is not itself a notification. |
| `vendors.transition-guides` | PQ vendor questions, Communicate with vendors and educate relevant stakeholders, question 2 | not covered | An organisational matter for the vendor; one application's test run cannot evidence it. |
| `vendors.classical-deprecation` | PQ vendor questions, Communicate with vendors and educate relevant stakeholders, question 3 | context | `client.fallback`, `server.fallback`, `ssh-client.fallback`, `ssh-server.fallback` |
| `vendors.staff-training` | PQ vendor questions, Communicate with vendors and educate relevant stakeholders, question 4 | not covered | An organisational matter for the vendor; one application's test run cannot evidence it. |
| `vendors.roadmap-2030` | PQ vendor questions, Communicate with vendors and educate relevant stakeholders, question 5 | not covered | A roadmap is a statement of intent; vendors.ready-by-2030 shows the current state of the tested build. |
| `vendors.standards-participation` | PQ vendor questions, Communicate with vendors and educate relevant stakeholders, question 6 | not covered | An organisational matter for the vendor; one application's test run cannot evidence it. |

## Sample

[`sample-compliance/compliance.md`](sample-compliance/compliance.md) and
[`.html`](sample-compliance/compliance.html) are copied unchanged from a real
CI run: the self-test job `action-compliance` on `main` at commit
[`16db1bb`](https://github.com/roei10101/pqassay/commit/16db1bbce4278271b9d5848f8be89bead85a174b)
([run 50836874591](https://github.com/roei10101/pqassay/actions/runs/50836874591)),
which runs `examples/policy-cnsa-good` (`require-group: SecP384r1MLKEM1024`)
with `compliance: all`. That job produces the same report, including the PDF,
on every pull request (artifact `pqassay-compliance-sample`) and checks the
key statuses. The unit tests use
[`tests/fixtures/result-policy-cnsa-good.json`](../tests/fixtures/result-policy-cnsa-good.json)
instead, so they run without Docker.

## Keeping the mapping right

Every citation was checked against the primary document on the date in
`verified`. When a framework is revised, update the document entry and the
affected requirements, set `verified` to the date of the new check, and
raise `mapping_version` if a requirement id changes meaning. A document added or checked
later than the rest carries its own `verified` date, which the report shows
with the source. The unit tests
fail when a requirement points to a check id that no longer exists, when a
requirement without evidence does not say why, and when this page misses a
requirement.
