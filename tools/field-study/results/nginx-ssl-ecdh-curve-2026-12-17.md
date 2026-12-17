## Field study: nginx ssl_ecdh_curve

669 configurations (148 distinct settings) collected 2026-12-17 from public repositories; peers in this run: OpenSSL 3.5, OpenSSL 3.0, go-default, go-classical, go-nist-only, go-split-clienthello, openssl41-default. Run time 352s.

| Result | Configurations |
| --- | --- |
| pass | 446 (67%) |
| fail | 218 (33%) |
| error: OpenSSL 3.5 rejects the setting (oqs-provider names, `auto`) | 5 (1%) |

| Finding | Configurations |
| --- | --- |
| a client without post-quantum support cannot connect (OpenSSL 3.0) | 112 (17%) |
| a hybrid-capable client does not get X25519MLKEM768 | 24 (4%) |
| a client that sends an X25519 key share first is not moved to the hybrid group (keyshare-preference) | 462 (69%) |
| a client with only NIST curves (P-256, P-384) cannot connect | 207 (31%) |
| at least one peer of the matrix fails | 218 (33%) |

| Count | ssl_ecdh_curve | Server preference | Protocols | Result | Failing checks | Warnings |
| --- | --- | --- | --- | --- | --- | --- |
| 105 | `X25519MLKEM768:X25519:prime256v1:secp384r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 68 | `X25519MLKEM768` | off | tls1.3-only | fail | server.fallback, server.peer.go-classical, server.peer.go-nist-only | - |
| 63 | `X25519MLKEM768:X25519:prime256v1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 39 | `X25519MLKEM768:X25519` | off | tls1.2+ | fail | server.peer.go-nist-only | server.keyshare-preference |
| 38 | `X25519MLKEM768:X25519` | off | tls1.3-only | fail | server.peer.go-nist-only | server.keyshare-preference |
| 38 | `X25519MLKEM768:X25519:prime256v1` | on | tls1.2+ | pass | - | server.keyshare-preference |
| 22 | `X25519MLKEM768` | off | tls1.2+ | fail | server.fallback, server.peer.go-classical, server.peer.go-nist-only | - |
| 20 | `X25519MLKEM768/X25519:prime256v1:secp384r1` | off | tls1.2+ | pass | - | - |
| 15 | `X25519MLKEM768/X25519:prime256v1:secp384r1` | off | tls1.3-only | pass | - | - |
| 15 | `X25519MLKEM768:X25519:prime256v1` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 14 | `X25519MLKEM768:X25519:secp256r1` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 14 | `X25519MLKEM768:X25519:secp256r1:secp384r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 11 | `X25519MLKEM768:X25519:prime256v1:secp384r1` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 9 | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/X448:secp521r1/secp384r1/X25519:secp256r1` | on | tls1.2+ | pass | - | - |
| 9 | `X25519MLKEM768:X25519:secp384r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 8 | `X25519MLKEM768:X25519:secp256r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 8 | `X25519MLKEM768:X25519:secp384r1` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 5 | `X25519MLKEM768:X25519:prime256v1:secp384r1` | on | tls1.2+ | pass | - | server.keyshare-preference |
| 5 | `X25519MLKEM768:secp384r1` | off | tls1.3-only | pass | - | - |
| 4 | `X25519MLKEM768/P-384/X25519` | off | tls1.2+ | pass | - | - |
| 4 | `X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1:prime256v1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 3 | `X25519MLKEM768` | off | no-tls1.3 | fail | server.downgrade, server.fallback, server.interop, server.peer.go-classical, server.peer.go-default, server.peer.go-nist-only, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 3 | `X25519MLKEM768/X25519:prime256v1` | off | tls1.2+ | pass | - | - |
| 3 | `X25519MLKEM768:X25519` | on | tls1.3-only | fail | server.peer.go-nist-only | server.keyshare-preference |
| 3 | `X25519MLKEM768:X25519:P-256` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 3 | `X25519MLKEM768:X25519:prime256v1:secp384r1` | on | tls1.3-only | pass | - | server.keyshare-preference |
| 3 | `X25519MLKEM768:x25519:secp521r1:secp384r1:prime256v1` | on | tls1.2+ | pass | - | server.keyshare-preference |
| 2 | `?X25519MLKEM768:?SecP256r1MLKEM768:?X25519:secp256r1:secp384r1` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 2 | `SecP384r1MLKEM1024/X25519MLKEM768/secp384r1` | on | tls1.3-only | pass | - | server.peer.go-default, server.peer.go-split-clienthello |
| 2 | `X25519MLKEM768/X25519:prime256v1:secp384r1` | on | tls1.2+ | pass | - | - |
| 2 | `X25519MLKEM768/secp384r1/X25519:prime256v1` | off | tls1.2+ | pass | - | - |
| 2 | `X25519MLKEM768:MLKEM1024:X25519:P-384:P-521` | on | tls1.2+ | pass | - | server.keyshare-preference |
| 2 | `X25519MLKEM768:SecP256r1MLKEM768:X25519` | off | tls1.3-only | fail | server.peer.go-nist-only | server.keyshare-preference |
| 2 | `X25519MLKEM768:SecP384r1MLKEM1024` | off | tls1.2+ | fail | server.fallback, server.peer.go-classical, server.peer.go-nist-only | - |
| 2 | `X25519MLKEM768:X25519:P-256:P-384:P-521` | on | tls1.2+ | pass | - | server.keyshare-preference |
| 2 | `X25519MLKEM768:X25519:prime256v1:secp384r1:secp521r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 2 | `X25519MLKEM768:X25519:prime256v1:secp384r1:secp521r1` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 2 | `X25519MLKEM768:X25519:secp384r1` | on | tls1.2+ | pass | - | server.keyshare-preference |
| 2 | `X25519MLKEM768:X25519:secp384r1:prime256v1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 2 | `X25519MLKEM768:X25519:secp384r1:prime256v1` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 2 | `X25519MLKEM768:X25519:secp521r1:secp384r1` | on | tls1.2+ | pass | - | server.keyshare-preference |
| 2 | `X25519MLKEM768:prime256v1:secp384r1` | off | tls1.2+ | pass | - | - |
| 2 | `X25519MLKEM768:x25519` | off | tls1.3-only | fail | server.peer.go-nist-only | server.keyshare-preference |
| 1 | `*X25519MLKEM768/?*X25519:?secp256r1/?X448:?secp384r1:?secp521r1/?ffdhe2048:?ffdhe3072` | on | tls1.2+ | pass | - | - |
| 1 | `?*X25519MLKEM768:?SecP384r1MLKEM1024:?MLKEM1024/?*X25519:?secp256r1/?X448:?secp384r1:?secp521r1/?ffdhe2048:?ffdhe3072` | off | tls1.2+ | pass | - | - |
| 1 | `?X25519MLKEM768/X25519:X448:secp384r1:secp256k1` | on | tls1.2+ | pass | - | - |
| 1 | `?X25519MLKEM768/X25519:prime256v1:secp384r1` | off | tls1.2+ | pass | - | - |
| 1 | `?X25519MLKEM768/X25519:secp384r1` | off | tls1.2+ | pass | - | - |
| 1 | `?X25519MLKEM768/X25519:secp384r1:prime256v1` | off | tls1.2+ | pass | - | - |
| 1 | `?X25519MLKEM768/X25519:secp384r1:prime256v1` | off | tls1.3-only | pass | - | - |
| 1 | `?X25519MLKEM768:?X25519:?secp256r1:?secp384r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `?X448MLKEM1024:X25519MLKEM768:SecP384r1MLKEM1024/X448:X25519/secp384r1` | on | tls1.2+ | pass | - | - |
| 1 | `DEFAULT:-X25519MLKEM768` | off | tls1.2+ | fail | server.downgrade, server.interop, server.peer.go-default, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `MLKEM1024` | off | tls1.2+ | fail | server.downgrade, server.fallback, server.interop, server.peer.go-classical, server.peer.go-default, server.peer.go-nist-only, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `MLKEM1024` | off | tls1.3-only | fail | server.downgrade, server.fallback, server.interop, server.peer.go-classical, server.peer.go-default, server.peer.go-nist-only, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `MLKEM1024` | on | tls1.3-only | fail | server.downgrade, server.fallback, server.interop, server.peer.go-classical, server.peer.go-default, server.peer.go-nist-only, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `MLKEM1024:X25519MLKEM768` | off | no-tls1.3 | fail | server.downgrade, server.fallback, server.interop, server.peer.go-classical, server.peer.go-default, server.peer.go-nist-only, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `MLKEM1024:X25519MLKEM768:MLKEM512:MLKEM768:prime256v1/secp384r1` | off | tls1.2+ | pass | - | - |
| 1 | `MLKEM1024:secp384r1` | off | tls1.3-only | fail | server.downgrade, server.interop, server.peer.go-default, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `MLKEM512:MLKEM768:MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024` | off | tls1.3-only | fail | server.fallback, server.peer.go-classical, server.peer.go-nist-only | - |
| 1 | `MLKEM768` | off | no-tls1.3 | fail | server.downgrade, server.fallback, server.interop, server.peer.go-classical, server.peer.go-default, server.peer.go-nist-only, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `MLKEM768:X25519MLKEM768` | off | no-tls1.3 | fail | server.downgrade, server.fallback, server.interop, server.peer.go-classical, server.peer.go-default, server.peer.go-nist-only, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `SecP256r1MLKEM768:prime256v1:X25519MLKEM768/X25519:SecP384r1MLKEM1024:MLKEM1024` | off | tls1.2+ | pass | - | - |
| 1 | `SecP384r1MLKEM1024/X25519MLKEM768/SecP256r1MLKEM768` | on | tls1.2+ | fail | server.fallback, server.peer.go-classical, server.peer.go-nist-only | server.peer.go-default, server.peer.go-split-clienthello |
| 1 | `SecP384r1MLKEM1024/X25519MLKEM768/SecP256r1MLKEM768/secp384r1/X25519/prime256v1` | on | tls1.2+ | pass | - | server.peer.go-default, server.peer.go-split-clienthello |
| 1 | `SecP384r1MLKEM1024:MLKEM1024` | off | tls1.2+ | fail | server.downgrade, server.fallback, server.interop, server.peer.go-classical, server.peer.go-nist-only, server.peer.openssl41-default | server.keyshare-preference, server.peer.go-default, server.peer.go-split-clienthello |
| 1 | `SecP384r1MLKEM1024:MLKEM1024` | off | tls1.3-only | fail | server.downgrade, server.fallback, server.interop, server.peer.go-classical, server.peer.go-nist-only, server.peer.openssl41-default | server.keyshare-preference, server.peer.go-default, server.peer.go-split-clienthello |
| 1 | `SecP384r1MLKEM1024:MLKEM1024` | on | tls1.3-only | fail | server.downgrade, server.fallback, server.interop, server.peer.go-classical, server.peer.go-nist-only, server.peer.openssl41-default | server.keyshare-preference, server.peer.go-default, server.peer.go-split-clienthello |
| 1 | `SecP384r1MLKEM1024:MLKEM1024:prime256v1/X25519MLKEM768:MLKEM768:secp384r1` | off | tls1.3-only | fail | server.downgrade, server.peer.openssl41-default | server.peer.go-default, server.peer.go-split-clienthello |
| 1 | `SecP384r1MLKEM1024:X25519MLKEM768/secp384r1:X25519:prime256v1` | off | tls1.2+ | pass | - | - |
| 1 | `SecP384r1MLKEM1024:X25519MLKEM768:MLKEM768:SecP256r1MLKEM768:prime256v1:X25519` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `SecP384r1MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768:x448:x25519:secp384r1:secp256r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `SecP384r1MLKEM1024:X25519MLKEM768:secp384r1` | off | tls1.3-only | pass | - | - |
| 1 | `X25519/X25519MLKEM768:prime256v1` | off | tls1.2+ | fail | server.downgrade, server.peer.go-default, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `X25519:SecP256r1MLKEM768:X25519MLKEM768:MLKEM768:MLKEM512` | off | tls1.3-only | fail | server.peer.go-nist-only | server.keyshare-preference |
| 1 | `X25519:X25519MLKEM768:prime256v1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519:X25519MLKEM768:secp384r1:secp256r1` | on | tls1.2+ | fail | server.downgrade, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `X25519:prime256v1:MLKEM768/secp384r1:X25519MLKEM768` | off | tls1.3-only | fail | server.downgrade, server.peer.go-default, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `X25519MLKEM768` | on | tls1.2+ | fail | server.fallback, server.peer.go-classical, server.peer.go-nist-only | - |
| 1 | `X25519MLKEM768` | on | tls1.3-only | fail | server.fallback, server.peer.go-classical, server.peer.go-nist-only | - |
| 1 | `X25519MLKEM768/X25519` | off | tls1.2+ | fail | server.peer.go-nist-only | - |
| 1 | `X25519MLKEM768/X25519` | on | tls1.2+ | fail | server.peer.go-nist-only | - |
| 1 | `X25519MLKEM768/X25519:P-256` | off | tls1.3-only | pass | - | - |
| 1 | `X25519MLKEM768/X25519:P-256:P-384` | off | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768/X25519:prime256v1` | off | tls1.3-only | pass | - | - |
| 1 | `X25519MLKEM768/X25519:prime256v1:secp384r1:secp521r1:X448` | on | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768/X25519:secp256r1` | off | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768/X25519:secp256r1/X448:secp384r1:secp521r1` | off | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768/X25519:secp384r1` | off | tls1.3-only | pass | - | - |
| 1 | `X25519MLKEM768/secp384r1:SecP384r1MLKEM1024/MLKEM1024:prime256v1` | off | tls1.3-only | pass | - | - |
| 1 | `X25519MLKEM768:DEFAULT` | off | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:P-256:X25519` | on | tls1.3-only | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:MLKEM1024:secp384r1` | off | tls1.3-only | pass | - | - |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:MLKEM768:MLKEM512:MLKEM1024` | on | tls1.2+ | fail | server.fallback, server.peer.go-classical, server.peer.go-nist-only | - |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/X25519:secp256r1:secp384r1` | on | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/X25519:secp384r1:prime256v1` | off | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/X25519:secp521r1:secp384r1` | on | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/X448:secp521r1/secp384r1/X25519:secp256r1/ffdhe2048` | on | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024/secp384r1` | off | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024:X25519:prime256v1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:prime256v1:secp384r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1` | on | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1:secp384r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP256r1MLKEM768:secp384r1:secp521r1:sect571r1` | on | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024` | off | tls1.3-only | fail | server.fallback, server.peer.go-classical, server.peer.go-nist-only | - |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024` | on | tls1.2+ | fail | server.fallback, server.peer.go-classical, server.peer.go-nist-only | - |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024` | on | tls1.3-only | fail | server.fallback, server.peer.go-classical, server.peer.go-nist-only | - |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024/secp384r1/X25519:prime256v1` | on | tls1.3-only | pass | - | - |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:X25519` | off | tls1.3-only | fail | server.peer.go-nist-only | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:X25519` | on | tls1.3-only | fail | server.peer.go-nist-only | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519` | off | tls1.3-only | fail | server.peer.go-nist-only | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024:X25519` | off | tls1.2+ | fail | server.peer.go-nist-only | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024:X25519` | off | tls1.3-only | fail | server.peer.go-nist-only | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024:X25519:prime256v1` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1:secp256r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1:secp256r1` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024:secp384r1:prime256v1` | on | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:SecP384r1MLKEM1024:x25519:secp384r1` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519` | off | no-tls1.3 | fail | server.downgrade, server.interop, server.peer.go-default, server.peer.go-nist-only, server.peer.go-split-clienthello, server.peer.openssl41-default | server.fallback, server.keyshare-preference, server.peer.go-classical |
| 1 | `X25519MLKEM768:X25519` | on | tls1.2+ | fail | server.peer.go-nist-only | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519:P-256:P-384` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519:P-256:P-384` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519:SecP384r1MLKEM1024:SecP256r1MLKEM768:secp521r1:secp384r1:prime256v1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519:auto` | off | tls1.2+ | error | - | - |
| 1 | `X25519MLKEM768:X25519:prime256v1` | on | tls1.3-only | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519:prime256v1:secp384r1:secp521r1` | on | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519:secp256r1:secp384r1:secp521r1:X448` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519:secp384r1` | on | tls1.3-only | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519:secp384r1:secp256r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519:secp384r1:secp521r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519:secp521r1` | off | tls1.2+ | fail | server.peer.go-nist-only | server.keyshare-preference |
| 1 | `X25519MLKEM768:X25519:secp521r1:secp384r1:prime256v1` | on | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:p384_mlkem768:x25519_mlkem512:x448_mlkem768:SecP256r1MLKEM768:SecP384r1MLKEM1024` | on | tls1.2+ | error | - | - |
| 1 | `X25519MLKEM768:prime256v1` | off | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:prime256v1:MLKEM512` | off | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:prime256v1:secp384r1` | on | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:prime256v1:x25519` | off | tls1.3-only | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:secp384r1:X25519:prime256v1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X25519MLKEM768:secp384r1:secp521r1` | on | tls1.2+ | pass | - | - |
| 1 | `X25519MLKEM768:x25519:secp384r1` | off | tls1.2+ | pass | - | server.keyshare-preference |
| 1 | `X448/X25519MLKEM768:X25519:prime256v1:secp384r1` | on | tls1.2+ | fail | server.downgrade, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `ffdhe2048/X25519MLKEM768:X25519:prime256v1` | on | tls1.2+ | fail | server.downgrade, server.peer.openssl41-default | server.fallback, server.keyshare-preference |
| 1 | `p521_mlkem1024:p384_mlkem768` | on | tls1.3-only | error | - | - |
| 1 | `p521_mlkem1024:p521_frodo1344shake:p521_bikel5:X25519MLKEM768` | on | tls1.3-only | error | - | - |
| 1 | `prime256v1/X25519MLKEM768:X25519` | off | tls1.3-only | fail | server.downgrade, server.peer.go-default, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `prime256v1/X25519MLKEM768:X25519` | on | tls1.2+ | fail | server.downgrade, server.peer.go-default, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
| 1 | `prime256v1:secp384r1:X25519:mlkem512:mlkem768:mlkem1024:X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:p256_mlkem512:p384_mlkem768:frodo640aes:frodo640shake:frodo976aes:frodo976shake:frodo1344aes:frodo1344shake:bikel1:bikel3:bikel5` | off | tls1.3-only | error | - | - |
| 1 | `secp384r1/MLKEM1024:X25519MLKEM768:X25519:prime256v1` | off | tls1.2+ | fail | server.downgrade, server.peer.go-default, server.peer.go-split-clienthello, server.peer.openssl41-default | server.keyshare-preference |
