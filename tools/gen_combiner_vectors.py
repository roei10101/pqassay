#!/usr/bin/env python3
"""Generate the hybrid combiner known-answer vectors (kat/vectors/combiner).

The two hybrids in pqassay's scope join an ML-KEM-768 secret and an X25519
secret in a fixed way:

- TLS 1.3 X25519MLKEM768: the key shares are the ML-KEM part followed by the
  X25519 part, and the shared secret is the ML-KEM secret followed by the
  X25519 secret (64 bytes).
- SSH mlkem768x25519-sha256 (RFC 10042): the same share layout, and the
  shared secret K is SHA-256 of the ML-KEM secret followed by the X25519
  secret (32 bytes).

A combiner that swaps the order or uses another hash interoperates with
nobody. Wycheproof has no vectors for either, so this script makes them.
Inputs come from SHAKE-256 of fixed labels (reproducible, no secrets);
every expected value comes from OpenSSL 3.5 through kat/combiner/reference.c:
the 64-byte TLS secret from OpenSSL's own X25519MLKEM768 KEM (the combiner
its TLS stack uses), the SSH secret from OpenSSL's SHA-256 of that. pqassay
never computes an expected value itself.

Usage: python3 tools/gen_combiner_vectors.py [--image combiner-reference]
Needs Docker. Writes the two vector files and SHA256SUMS. The self-test job
combiner-vectors runs it and fails if the vendored files differ.
"""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "kat" / "vectors" / "combiner"
REFERENCE_DIR = ROOT / "kat" / "combiner"
WYCHEPROOF_ENCAPS = ROOT / "kat" / "vectors" / "wycheproof" / "mlkem_768_encaps_test.json"

EK_BYTES, CT_BYTES, X_BYTES = 1184, 1088, 32
# Low-order X25519 public keys: the X25519 result is all zero, which RFC 8446
# (section 7.4.2) and RFC 8731 (section 3) require a peer to refuse.
LOW_ORDER = {"zero point": "00" * 32, "point of order 4 (u = 1)": "01" + "00" * 31}


def shake(label: str, n: int) -> str:
    return hashlib.shake_256(label.encode()).hexdigest(n)


class Reference:
    """The OpenSSL 3.5 reference program, one request per call."""

    def __init__(self, image: str):
        self.proc = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--network", "none", image],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def __call__(self, *args: str) -> list[str] | None:
        self.proc.stdin.write(" ".join(args) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline().split()
        if not line:
            sys.exit(f"reference program stopped at {args[0]}")
        return None if line == ["ERR"] else line

    def close(self):
        self.proc.stdin.close()
        self.proc.wait()


def must(value, what):
    if value is None:
        sys.exit(f"reference refused a valid input: {what}")
    return value


def must_refuse(value, what):
    if value is not None:
        sys.exit(f"reference accepted an input that must be refused: {what}")


def client_key(ref, label):
    seed = shake(f"{label} client ML-KEM seed", 64)
    xpriv = shake(f"{label} client X25519 private", 32)
    ek, dk = must(ref("mlkem768-keygen", seed), "keygen")
    xpub = must(ref("x25519-public", xpriv), "x25519 public")[0]
    return seed, dk, ek, xpriv, xpub


def tls_secret(ref, dk, xpriv, share):
    out = ref("x25519mlkem768-decaps", dk, xpriv, share)
    return out[0] if out else None


def decaps_tests(ref):
    tests = []

    def add(comment, flags, seed, xpriv, share, k, result):
        tests.append({"tcId": len(tests) + 1, "comment": comment, "flags": flags,
                      "seed": seed, "x25519_private": xpriv, "share": share,
                      "k": k, "result": result})

    for i in range(16):
        label = f"decaps {i}"
        seed, dk, ek, xpriv, xpub = client_key(ref, label)
        m = shake(f"{label} encapsulation randomness", 32)
        c, k_mlkem = must(ref("mlkem768-encaps", ek, m), "encaps")
        spriv = shake(f"{label} server X25519 private", 32)
        spub = must(ref("x25519-public", spriv), "server x25519 public")[0]
        k_x = must(ref("x25519-derive", spriv, xpub), "x25519 derive")[0]
        share = c + spub
        k = must(tls_secret(ref, dk, xpriv, share), "hybrid decaps")
        # A cross-check, not the expected value: OpenSSL's combiner must equal
        # the layout the specifications give, or the vectors are wrong.
        if k != k_mlkem + k_x:
            sys.exit("OpenSSL's X25519MLKEM768 secret is not ML-KEM || X25519")
        add("valid share", [], seed, xpriv, share, k, "valid")
        if i < 4:
            pos = (i * 271) % CT_BYTES
            bad = bytearray(bytes.fromhex(c))
            bad[pos] ^= 0x01
            modified = bad.hex() + spub
            k_rej = must(tls_secret(ref, dk, xpriv, modified), "implicit rejection")
            if k_rej == k:
                sys.exit("modified ciphertext gave the same secret")
            add(f"ML-KEM ciphertext byte {pos} modified: the ML-KEM part is the implicit "
                "rejection secret and the share must still be accepted",
                ["ImplicitRejection"], seed, xpriv, modified, k_rej, "valid")
        if i == 0:
            for name, point in LOW_ORDER.items():
                share_lo = c + point
                must_refuse(tls_secret(ref, dk, xpriv, share_lo), name)
                add(f"X25519 part is a low-order public key ({name}): the X25519 secret "
                    "is all zero", ["LowOrderPublic"], seed, xpriv, share_lo, "", "invalid")
            for cut, flag in ((share[:-2], "ShortShare"), (share + "00", "LongShare")):
                must_refuse(tls_secret(ref, dk, xpriv, cut), flag)
                add(f"share of {len(cut) // 2} bytes instead of {CT_BYTES + X_BYTES}",
                    [flag], seed, xpriv, cut, "", "invalid")
    return tests


def modulus_overflow_keys():
    """ML-KEM-768 encapsulation keys that fail the FIPS 203 modulus check
    (Wycheproof, flag ModulusOverflow)."""
    data = json.loads(WYCHEPROOF_ENCAPS.read_text())
    return [t["ek"] for g in data["testGroups"] for t in g["tests"]
            if "ModulusOverflow" in t.get("flags", [])][:3]


def encaps_tests(ref):
    tests = []

    def add(comment, flags, client_share, m, spriv, server_share, k, result):
        tests.append({"tcId": len(tests) + 1, "comment": comment, "flags": flags,
                      "client_share": client_share, "m": m, "x25519_private": spriv,
                      "server_share": server_share, "k": k, "result": result})

    for i in range(16):
        label = f"encaps {i}"
        _, dk, ek, xpriv, xpub = client_key(ref, label)
        m = shake(f"{label} encapsulation randomness", 32)
        spriv = shake(f"{label} server X25519 private", 32)
        c, k_mlkem = must(ref("mlkem768-encaps", ek, m), "encaps")
        spub = must(ref("x25519-public", spriv), "server x25519 public")[0]
        k_x = must(ref("x25519-derive", spriv, xpub), "x25519 derive")[0]
        server_share = c + spub
        k = must(tls_secret(ref, dk, xpriv, server_share), "hybrid decaps")
        if k != k_mlkem + k_x:
            sys.exit("OpenSSL's X25519MLKEM768 secret is not ML-KEM || X25519")
        client_share = ek + xpub
        add("valid client share", [], client_share, m, spriv, server_share, k, "valid")
        if i == 0:
            for name, point in LOW_ORDER.items():
                must_refuse(ref("x25519-derive", spriv, point), name)
                add(f"X25519 part is a low-order public key ({name}): the X25519 secret "
                    "is all zero", ["LowOrderPublic"], ek + point, m, spriv, "", "", "invalid")
            for cut, flag in ((client_share[:-2], "ShortShare"), (client_share + "00", "LongShare")):
                add(f"client share of {len(cut) // 2} bytes instead of {EK_BYTES + X_BYTES}",
                    [flag], cut, m, spriv, "", "", "invalid")
            for bad_ek in modulus_overflow_keys():
                must_refuse(ref("mlkem768-encaps", bad_ek, m), "modulus overflow")
                add("ML-KEM part fails the FIPS 203 modulus check (Wycheproof key)",
                    ["ModulusOverflow"], bad_ek + xpub, m, spriv, "", "", "invalid")
    return tests


def ssh_variant(ref, tests):
    """The same tests with K = SHA-256(ML-KEM secret || X25519 secret)."""
    out = []
    for t in tests:
        t = dict(t)
        if t["k"]:
            t["k"] = must(ref("sha256", t["k"]), "sha256")[0]
        out.append(t)
    return out


def vector_file(algorithm, secret, decaps, encaps):
    notes = {
        "ImplicitRejection": "A modified ML-KEM ciphertext is not an error: decapsulation "
                             "returns the FIPS 203 implicit-rejection secret.",
        "LowOrderPublic": "The X25519 secret is all zero; RFC 8446 section 7.4.2 and "
                          "RFC 8731 section 3 require refusing it.",
        "ShortShare": "A share one byte short must be refused.",
        "LongShare": "A share one byte long must be refused.",
        "ModulusOverflow": "An ML-KEM encapsulation key that fails the FIPS 203 modulus "
                           "check must be refused.",
    }
    return {
        "algorithm": algorithm,
        "secret": secret,
        "generatorVersion": "pqassay tools/gen_combiner_vectors.py",
        "source": "Expected values from OpenSSL 3.5 (kat/combiner/reference.c)",
        "numberOfTests": len(decaps) + len(encaps),
        "notes": notes,
        "testGroups": [{"type": "HybridDecaps", "tests": decaps},
                       {"type": "HybridEncaps", "tests": encaps}],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--image", default="pqassay-combiner-reference")
    args = parser.parse_args()
    build = subprocess.run(["docker", "build", "-t", args.image, str(REFERENCE_DIR)],
                           capture_output=True, text=True)
    if build.returncode != 0:
        sys.stderr.write(build.stderr[-4000:])
        sys.exit(f"building the reference program failed (exit {build.returncode})")
    ref = Reference(args.image)
    version = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "openssl", args.image, "version"],
        capture_output=True, text=True, check=True).stdout.strip()
    decaps, encaps = decaps_tests(ref), encaps_tests(ref)
    files = {
        "x25519mlkem768_test.json": vector_file(
            "X25519MLKEM768", "ML-KEM-768 shared secret || X25519 shared secret (64 bytes)",
            decaps, encaps),
        "mlkem768x25519_sha256_test.json": vector_file(
            "mlkem768x25519-sha256",
            "SHA-256(ML-KEM-768 shared secret || X25519 shared secret) (32 bytes)",
            ssh_variant(ref, decaps), ssh_variant(ref, encaps)),
    }
    ref.close()
    OUT.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        data["source"] += f", {version}"
        (OUT / name).write_text(json.dumps(data, indent=2) + "\n")
    sums = "".join(f"{hashlib.sha256((OUT / n).read_bytes()).hexdigest()}  {n}\n"
                   for n in sorted(files))
    (OUT / "SHA256SUMS").write_text(sums)
    print(f"wrote {len(decaps) + len(encaps)} tests per file to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
