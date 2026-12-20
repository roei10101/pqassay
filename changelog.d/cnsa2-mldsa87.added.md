`profile: cnsa2` also requires ML-DSA-87 signatures (CNSA 2.0 TLS profile,
section 8), as if each TLS role set `require-signature: mldsa87`: a server
needs an ML-DSA-87 certificate next to its classical one. When a server's
ML-DSA certificate uses another parameter set, the policy signature check
says so. The result's `policy` now carries `require_signature`, and the
compliance report uses the policy signature check as direct evidence for
`cnsa2.mldsa87`. New example `nginx-cnsa2-broken-mldsa65`.
