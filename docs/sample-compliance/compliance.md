# pqassay compliance report

| | |
| --- | --- |
| Run result | All required checks passed |
| Scope | MVP 0: TLS 1.3, X25519MLKEM768, application as server |
| Repository | roei10101/pqassay |
| Commit | 987d650700fd0f81176e47631957c13918b84081 |
| Ref | refs/heads/main |
| Workflow run | https://github.com/roei10101/pqassay/actions/runs/50140905620/attempts/1 |
| Generated (UTC) | 2026-12-17T19:41:10Z |
| Mapping | version 1, sources verified 2026-12-17 |

## Summary

| Framework | Failed | Needs attention | Evidenced | Partly evidenced | Context only | Not shown by this run | Not covered by pqassay |
| --- | --- | --- | --- | --- | --- | --- | --- |
| NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) | 0 | 0 | 0 | 5 | 0 | 1 | 2 |
| OMB M-26-15, Execution of the Migration to Post-Quantum Cryptography | 0 | 0 | 2 | 3 | 1 | 1 | 1 |
| NIST: FIPS 203, SP 800-227 and NIST IR 8547 | 0 | 0 | 2 | 2 | 1 | 2 | 1 |
| IETF protocol specifications: RFC 10024 (TLS 1.3) and RFC 10042 (SSH) | 0 | 0 | 2 | 0 | 0 | 2 | 1 |
| EU Coordinated Implementation Roadmap for the Transition to PQC | 0 | 0 | 1 | 3 | 0 | 0 | 0 |
| UK NCSC: Timelines for migration to post-quantum cryptography | 0 | 0 | 1 | 1 | 1 | 0 | 0 |

Statuses: **Failed**: a check that evidences this requirement failed; **Needs attention**: a check that evidences this requirement gave a warning; **Evidenced**: checks or observations of this run directly support the requirement; **Partly evidenced**: this run supports part of the requirement; the notes say which part; **Context only**: results relevant to the requirement, without a verdict; **Not shown by this run**: pqassay can test this, but this run did not (see how to test); **Not covered by pqassay**: outside what pqassay can test; another kind of evidence is needed.

## NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)

Applies to: National security systems (NSS) and the vendors that supply them. Not binding on other systems; often used as a high-assurance benchmark.

| Requirement | Source | Status | Evidence from this run |
| --- | --- | --- | --- |
| `cnsa2.kem-mlkem1024` Key establishment uses ML-KEM-1024 (FIPS 203, category 5) at all classification levels. | CNSA 2.0 FAQ, CNSA 2.0 algorithm table (p. 3) | **Partly evidenced** | server.policy-group (pass) [partial]: SecP384r1MLKEM1024 contains ML-KEM-1024 combined with ECDH P-384. The CNSA 2.0 FAQ does not require hybrids and the CNSA TLS profile names only ML-KEM-1024, so whether this hybrid satisfies an NSS authorizing official is their decision.<br>How to test: Set require-group: MLKEM1024 in the server or client section of pqassay.yml, and add a kat: harness that implements ML-KEM-1024. X25519MLKEM768 (ML-KEM-768, category 3) does not meet this requirement. |
| `cnsa2.web-prefer-2025` Web browsers, web servers and cloud services support and prefer CNSA 2.0 algorithms by 2025. Deadline: 2025. | CNSA 2.0 FAQ, Timeframe for web browsers/servers and cloud services (p. 10) | **Partly evidenced** | server.policy-group (pass) [partial]: Shown for the SecP384r1MLKEM1024 hybrid; see cnsa2.kem-mlkem1024 on hybrids.<br>How to test: Set require-group: MLKEM1024 in pqassay.yml. |
| `cnsa2.web-exclusive-2033` Exclusively use CNSA 2.0 algorithms by 2033: a CNSA server accepts no key establishment other than ML-KEM-1024. Deadline: 2033. | CNSA 2.0 FAQ, Timeframe for web browsers/servers and cloud services (p. 10); CNSA TLS profile section 7.2.1 | **Not covered by pqassay** | pqassay tests transition deployments: its classic fallback checks require that clients without post-quantum support still connect, which an exclusive CNSA 2.0 endpoint must refuse. An exclusive-mode profile is not implemented yet. |
| `cnsa2.tls13` CNSA TLS clients and servers negotiate TLS 1.3 and never an earlier version in CNSA-compliant mode. | CNSA 2.0 TLS profile (draft-06), Section 6 | **Partly evidenced** | server.policy-group (protocol TLSv1.3) [partial]: The policy-group handshakes used TLS 1.3. pqassay does not check that TLS 1.2 is refused.<br>How to test: Set require-group: MLKEM1024 in pqassay.yml. Refusal of TLS 1.2 is not checked. |
| `cnsa2.tls-aes256` The cipher suite is TLS_AES_256_GCM_SHA384, and a CNSA server selects it when the client offers it. | CNSA 2.0 TLS profile (draft-06), Section 7.1 | **Partly evidenced** | server.policy-group (cipher TLS_AES_256_GCM_SHA384) [partial]: The server selected TLS_AES_256_GCM_SHA384 for an OpenSSL 3.5 client offering its default cipher suites, which include it.<br>How to test: Set require-group: MLKEM1024 in the server section of pqassay.yml. The cipher suite is observed in the server role only. |
| `cnsa2.mldsa87` Digital signatures use ML-DSA-87 (FIPS 204, category 5). | CNSA 2.0 FAQ, CNSA 2.0 algorithm table (p. 3); CNSA TLS profile section 8 | **Not shown by this run** | How to test: Serve an ML-DSA-87 certificate; pqassay observes the handshake signature in the server role. Client certificates are not checked. |
| `cnsa2.no-psk-ke` Session resumption keeps a key exchange: psk_ke mode is not used, clients request psk_dhe_ke. | CNSA 2.0 TLS profile (draft-06), Sections 9 and 10 | **Partly evidenced** | server.session-keys (pass) [partial]: A resuming OpenSSL 3.5 client offered both psk_ke and psk_dhe_ke; the check fails or warns if the server resumes without a key exchange. Client behaviour is not checked.<br>How to test: Configure the server role; the check runs when interoperability passes. |
| `cnsa2.niap-validation` Products in national security systems are NIAP-validated (CNSSP 11), which generally requires CNSA 2.0 compliance and NIST CMVP module validation. | CNSA 2.0 FAQ, Validation questions (pp. 4, 15-16) | **Not covered by pqassay** | Product certification (NIAP, CMVP/FIPS 140-3) is done by accredited labs. pqassay produces engineering evidence, not certification. |

## OMB M-26-15, Execution of the Migration to Post-Quantum Cryptography

Applies to: US federal agencies (not national security systems, section 1), and through procurement (section 3.C.4) the vendors whose products agencies buy.

| Requirement | Source | Status | Evidence from this run |
| --- | --- | --- | --- |
| `omb.tls13` Support TLS 1.3 (or a successor) as soon as practicable, and not later than January 2, 2030. Deadline: 2030-01-02. | OMB M-26-15, Appendix A, section 4 | **Evidenced** | server.interop (protocol TLSv1.3), server.fallback (protocol TLSv1.3), server.downgrade (protocol TLSv1.3): The application completed TLS 1.3 handshakes. |
| `omb.pqc-key-establishment` Migrate high value assets and high impact systems to PQC key establishment by 2030; network terminators support PQC-capable key exchange using NIST PQC algorithms. Deadline: 2030-12-31. | OMB M-26-15, Section 3.D (Phase 3, 2028-2030); Appendix A, sections 4 and 7 | **Evidenced** | server.interop (pass), server.downgrade (pass): TLS: the application negotiates a hybrid with ML-KEM (FIPS 203) with independent implementations, and honest default peers end up with it. |
| `omb.nist-algorithms` Use the NIST PQC standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) and align with NIST IR 8547. | OMB M-26-15, Appendix A, section 1 | **Partly evidenced** | server.interop (pass) [partial]: Interoperability with independent ML-KEM implementations shows the algorithm in use is ML-KEM; it is not a conformance test.<br>How to test: Add a kat: harness to pqassay.yml for direct known-answer evidence. |
| `omb.downgrade-resistance` Protocol negotiation resists downgrade attacks, and devices can be configured to use only acceptable algorithms. | OMB M-26-15, Appendix A, section 5 | **Partly evidenced** | server.downgrade (pass), server.keyshare-preference (pass) [partial]: Honest peers that support post-quantum key exchange end up with it, and a client does not retry classically after a broken handshake. These are configuration checks, not an active man-in-the-middle test; TLS 1.3 transcript binding is what stops an active downgrade.<br>server.peer.go-default (pass), server.peer.rustls-default (pass), server.peer.java27-default (pass), server.peer.java21-default (pass), server.peer.boringssl-default (pass), server.peer.openssl41-default (pass) [partial]: The same with the peer matrix (Go, rustls, Java, BoringSSL, OpenSSL; OpenSSH, Dropbear, PuTTY, libssh).<br>How to test: Configure the server or client role in pqassay.yml. |
| `omb.cbom` A continuously updated cryptographic inventory feeds a central Cryptographic Bill of Materials (CBOM). | OMB M-26-15, Appendix A, section 6 | **Partly evidenced** | cbom.json (pass) [partial]: cbom.json (CycloneDX 1.7) lists the algorithms observed in this run. It covers only what the handshakes and known-answer tests exercised, not the whole application.<br>How to test: Run with the evidence pack (evidence: true) or --cbom-out. |
| `omb.signatures-2031` Migrate the same systems to PQC digital signatures in 2031. Deadline: 2031. | OMB M-26-15, Section 3.D (Phase 4, 2031) | **Not shown by this run** | How to test: Serve an ML-DSA certificate in the server role. |
| `omb.crypto-agility` All systems are cryptographically agile: algorithms can be replaced with minimal disruption. | OMB M-26-15, Section 3.D (Phases 3 and 4); Appendix A, section 5 | **Not covered by pqassay** | Agility is a property of the design and the operations process. pqassay shows one configuration at one commit; running it on every pull request shows that later changes keep the migration working, which supports an agility programme but does not prove it. |
| `omb.legacy-identification` Legacy systems that cannot support PQC or hybrid cryptography are identified and prioritised for replacement. | OMB M-26-15, Section 3.C.3 | **Context only** | server.fallback (pass), server.peer.go-classical (pass), server.peer.rustls-classical (pass), server.peer.java21-default (pass), server.peer.boringssl-classical (pass): The classical peers stand for counterparts that cannot do post-quantum key exchange yet. These results show which of them the application still serves; finding them in an estate is outside pqassay. |

## NIST: FIPS 203, SP 800-227 and NIST IR 8547

Applies to: US federal systems and FIPS 140-3 validated modules; widely used as the reference for ML-KEM everywhere.

| Requirement | Source | Status | Evidence from this run |
| --- | --- | --- | --- |
| `nist.encaps-key-check` Before encapsulating, check the encapsulation key: correct length (type check) and every coefficient below q (modulus check). | FIPS 203, FIPS 203 section 7.2 (encapsulation key check); SP 800-227 section 3.2 | **Evidenced** | server.hybrid-share-validation (pass): The server got an ML-KEM key with a coefficient of 4095 (modulus check) and a share one byte short (type check), and must abort both. |
| `nist.decaps-input-check` Before decapsulating, check the ciphertext and decapsulation key; a modified ciphertext gives an implicit-rejection key, not an error that leaks information. | FIPS 203, FIPS 203 section 7.3 (decapsulation input check) and section 6.3 (implicit rejection) | **Not shown by this run** | How to test: Add a kat: harness for direct evidence; the client role adds the ciphertext length probe. |
| `nist.keygen` Key generation from a seed produces the FIPS 203 encapsulation key. | FIPS 203, FIPS 203 sections 6.1 and 7.1 (ML-KEM.KeyGen) | **Not shown by this run** | How to test: Add a kat: harness to pqassay.yml. |
| `nist.parameter-strength` Use an ML-KEM parameter set whose security strength meets the application's; NIST recommends ML-KEM-768 (category 3) as the default. | NIST IR 8547, NIST IR 8547 section 4.1.2, Table 5; SP 800-227 section 3.1 | **Evidenced** | server.interop (group X25519MLKEM768), server.downgrade (group X25519MLKEM768), server.policy-group (group SecP384r1MLKEM1024): The negotiated TLS group uses ML-KEM-768 (category 3) or ML-KEM-1024 (category 5). |
| `nist.hybrid-combiner` A hybrid combines an approved KEM's shared secret with the classical one through an approved key combiner (SP 800-56C), in the order the protocol specifies. | NIST IR 8547, NIST IR 8547 section 3.2.1; SP 800-227 section 4.6.2 | **Partly evidenced** | server.interop (pass) [partial]: Independent implementations derive the same keys, so the combiner and its order match the protocol (RFC 10024 section 4.3, RFC 10042 section 2.4); a wrong combiner fails these checks. Whether the module's KDF is FIPS-approved is not shown.<br>How to test: Configure any TLS or SSH role in pqassay.yml. |
| `nist.ephemeral-keys` An ephemeral key pair is used for only one key establishment and destroyed as soon as possible after use. | SP 800-227, SP 800-227 section 4.2 | **Partly evidenced** | server.session-keys (pass) [partial]: The server's ephemeral X25519 share differs between two connections and resumption keeps a key exchange. The ML-KEM side of the server is an encapsulation, fresh by construction; reuse of the client's ML-KEM key pair is not checked.<br>How to test: Configure the server role; the check runs when interoperability passes. |
| `nist.classical-sunset` Quantum-vulnerable key establishment (ECDH, finite-field DH, RSA) is deprecated after 2030 and disallowed after 2035. Deadline: 2035. | NIST IR 8547, NIST IR 8547 section 4.1.2, Table 4 | **Context only** | server.fallback (pass): A passing fallback check means the application still completes a classical-only key exchange with legacy peers. That is allowed until the end of 2035 (deprecated after 2030); plan its removal. |
| `nist.fips140-validation` Federal use requires a FIPS 140-3 validated module; a hybrid can be validated when at least one input comes from an approved scheme. | NIST IR 8547, NIST IR 8547 section 4.1.2 | **Not covered by pqassay** | Module validation is done by accredited labs under CMVP. pqassay neither performs nor checks it. |

## IETF protocol specifications: RFC 10024 (TLS 1.3) and RFC 10042 (SSH)

Applies to: Anyone who claims to implement these hybrid key exchanges; the base for interoperability.

| Requirement | Source | Status | Evidence from this run |
| --- | --- | --- | --- |
| `ietf.tls-hybrid-interop` X25519MLKEM768 (codepoint 0x11EC) works as specified with other implementations: share format, ordering and shared secret. | RFC 10024, RFC 10024 sections 4 and 7.1 | **Evidenced** | server.interop (pass), server.peer.go-default (pass), server.peer.go-split-clienthello (pass), server.peer.rustls-default (pass), server.peer.java27-default (pass), server.peer.java21-default (pass), server.peer.boringssl-default (pass), server.peer.openssl41-default (pass): Handshakes with OpenSSL 3.5 and the peer matrix complete with X25519MLKEM768. |
| `ietf.tls-server-share-check` The server MUST perform the FIPS 203 encapsulation key check on the client's share and abort with illegal_parameter if it fails. | RFC 10024, RFC 10024 section 4.2 | **Evidenced** | server.hybrid-share-validation (pass): Bad-coefficient and short shares; the server must answer both with an alert. pqassay accepts any alert, not only illegal_parameter. |
| `ietf.tls-client-share-check` The client MUST check the ciphertext length, and both sides validate the ECDHE share and reject an all-zero X25519 secret. | RFC 10024, RFC 10024 sections 4.2 and 4.3 | **Not shown by this run** | How to test: Configure the client role; the checks run when the client's first ClientHello carries an X25519MLKEM768 key share. |
| `ietf.ssh-mlkem-interop` mlkem768x25519-sha256 works as specified, including the shared secret K = HASH(K_PQ \|\| K_CL). | RFC 10042, RFC 10042 sections 2.3.3 and 2.4 | **Not shown by this run** | How to test: Configure the ssh-server or ssh-client role in pqassay.yml. |
| `ietf.ssh-input-checks` The server checks the client's ML-KEM key (FIPS 203 section 7.2) and the client checks the ciphertext; on failure the connection is aborted with SSH_DISCONNECT_KEY_EXCHANGE_FAILED. | RFC 10042, RFC 10042 section 2.1 | **Not covered by pqassay** | pqassay sends no malformed SSH key exchange messages yet; it checks this only for TLS. |

## EU Coordinated Implementation Roadmap for the Transition to PQC

Applies to: EU Member States and, through them, operators of high- and medium-risk use cases (critical infrastructure). Recommendations, not law.

| Requirement | Source | Status | Evidence from this run |
| --- | --- | --- | --- |
| `eu.high-risk-2030` The PQC transition of high-risk use cases is completed by 31 December 2030 (medium-risk by 31 December 2035). Deadline: 2030-12-31. | EU PQC roadmap v1.1, Section 4.1, milestone 2 | **Partly evidenced** | server.interop (pass), server.downgrade (pass) [partial]: The application uses post-quantum key exchange in the tested roles. Whether a use case is high-risk, and whether the rest of it has migrated, is outside pqassay.<br>How to test: Configure any TLS or SSH role in pqassay.yml. |
| `eu.hybrid` Use standardised and tested hybrid solutions whenever feasible and suitable. | EU PQC roadmap v1.1, Section 4.1 | **Evidenced** | server.interop (group X25519MLKEM768), server.downgrade (group X25519MLKEM768), server.policy-group (group SecP384r1MLKEM1024): The negotiated TLS group is a standardised hybrid (RFC 10024). |
| `eu.testing` Run pilots and testing to ensure business continuity during the transition. | EU PQC roadmap v1.1, Section 4.2 (milestone 1) | **Partly evidenced** | server.fallback (pass), server.peer.go-default (pass), server.peer.go-classical (pass), server.peer.go-nist-only (pass), server.peer.go-split-clienthello (pass), server.peer.rustls-default (pass), server.peer.rustls-classical (pass), server.peer.java27-default (pass), server.peer.java21-default (pass), server.peer.boringssl-default (pass), server.peer.boringssl-classical (pass), server.peer.openssl41-default (pass) [partial]: Clients and servers without post-quantum support, and independent implementations, still connect after the change.<br>How to test: Configure any TLS or SSH role in pqassay.yml. |
| `eu.inventory` Create and maintain current inventories of cryptographic assets, preferably in a standardised format such as a CBOM. | EU PQC roadmap v1.1, Section 6.2 | **Partly evidenced** | cbom.json (pass) [partial]: cbom.json lists the algorithms observed in this run only.<br>How to test: Run with the evidence pack (evidence: true) or --cbom-out. |

## UK NCSC: Timelines for migration to post-quantum cryptography

Applies to: UK organisations, in particular operators of critical national infrastructure. Guidance, not law.

| Requirement | Source | Status | Evidence from this run |
| --- | --- | --- | --- |
| `uk.no-fallback-in-use` Check that systems actually use PQC and do not fall back to traditional cryptography. | NCSC PQC timelines, Planning your PQC migration: Executing your migration plan | **Evidenced** | server.downgrade (pass), server.keyshare-preference (pass): Default peers that support post-quantum key exchange get it.<br>server.peer.go-default (pass), server.peer.rustls-default (pass), server.peer.java27-default (pass), server.peer.java21-default (pass), server.peer.boringssl-default (pass), server.peer.openssl41-default (pass): The same with the TLS peer matrix. |
| `uk.interop-testing` Testing covers integration and interoperability with the other services the system depends on. | NCSC PQC timelines, Planning your PQC migration: Executing your migration plan | **Partly evidenced** | server.fallback (pass), server.peer.go-default (pass), server.peer.go-classical (pass), server.peer.go-nist-only (pass), server.peer.go-split-clienthello (pass), server.peer.rustls-default (pass), server.peer.rustls-classical (pass), server.peer.java27-default (pass), server.peer.java21-default (pass), server.peer.boringssl-default (pass), server.peer.boringssl-classical (pass), server.peer.openssl41-default (pass) [partial]: Interoperability with a fixed set of reference implementations; the services this system actually talks to were not tested.<br>How to test: Configure any TLS or SSH role in pqassay.yml. |
| `uk.migration-2035` Discovery and a plan by 2028, highest-priority migration by 2031, migration of all systems, services and products by 2035. Deadline: 2035. | NCSC PQC timelines, Executive summary: key milestones; Timelines for PQC migration | **Context only** | server.interop (pass): Shows the migration state of this application only; organisation-wide discovery and planning are outside pqassay. |

## What this report does not prove

- This report is not a certification, attestation or authorisation. It maps the results of one automated test run to published requirements; deciding whether a system complies is the job of the responsible assessor or authorising official.
- The mapping is pqassay's reading of the cited documents, checked against the primary sources on the date given under Sources. Requirement texts are paraphrases; the cited section is authoritative. Guidance changes: check the current version before relying on a mapping.
- Statuses describe the application as built from the recorded commit, in the roles configured for this run, against the listed reference peers. Other builds, deployments, configurations and peers were not tested.
- Organisational requirements (inventories of the whole estate, migration plans, risk assessments, procurement, timelines) are outside one application's test run, even where a check supports them.

## Sources

- The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ (National Security Agency, 2024-04). Cybersecurity Information Sheet. Secondary sources describe a version 2.1 (December 2024) that keeps the same algorithms; pqassay cites the version it could read. <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF>
- Commercial National Security Algorithm (CNSA) Suite Profile for TLS 1.3 (draft-becker-cnsa2-tls-profile-06) (NSA authors, IETF Internet-Draft, 2026-10-30). Internet-Draft, intended Informational; states it has no IETF consensus. The only published TLS 1.3 profile for CNSA 2.0, so the TLS requirements below cite it. <https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/>
- M-26-15, Execution of the Migration to Post-Quantum Cryptography (Office of Management and Budget, Executive Office of the President, 2026-06-24). Memorandum in force. <https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf>
- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (NIST, 2024-08-13). Final standard. <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>
- SP 800-227, Recommendations for Key-Encapsulation Mechanisms (NIST, 2025-09). Final. <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf>
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards (NIST, 2026-10). Published October 2026. <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>
- RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3 (IETF, 2026-08). Standards Track (formerly draft-ietf-tls-ecdhe-mlkem). <https://www.rfc-editor.org/rfc/rfc10024.html>
- RFC 10042, Post-Quantum/Traditional Hybrid Key Exchange with ML-KEM for Use in SSH (IETF, 2026-08). Informational. <https://www.rfc-editor.org/rfc/rfc10042.html>
- A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography, Part 1 (NIS Cooperation Group, EU PQC Workstream, 2025-06-23). Published recommendation. <https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography>
- Timelines for migration to post-quantum cryptography (National Cyber Security Centre (UK), 2025-03-20). Guidance. <https://www.ncsc.gov.uk/guidance/pqc-migration-timelines>

Citations verified against these documents on 2026-12-17.
