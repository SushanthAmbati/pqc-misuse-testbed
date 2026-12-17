# pqc-misuse-testbed

This is a set of small Python programs that misuse post-quantum cryptography (PQC) APIs on purpose, with every mistake labeled in the code. The goal is to measure which of these mistakes today's static analyzers catch.

The programs use ML-KEM and ML-DSA through two libraries,
[pyca/cryptography](https://cryptography.io) and
[liboqs-python](https://github.com/open-quantum-safe/liboqs-python).

> This code is insecure on purpose. Don't copy any of it into real software.

## Results

Tested with Semgrep 1.189.0 and CodeQL 2.27.7 (python-queries 1.9.2).

CodeQL and bandit caught both classical controls, so the scans ran correctly. Of the 20 seeded
PQC misuses, the nine rulesets together flagged 4, and each of those was caught by a rule written
for classical code or a generic bug.

| Tool / ruleset | Controls caught | Seeded misuses caught | False positives on correct code |
|---|---|---|---|
| CodeQL code-scanning (default setup) | 2/2 | 1/20 | 0 |
| CodeQL security-extended | 2/2 | 2/20 | 0 |
| CodeQL security-and-quality | 2/2 | 2/20 | 0 |
| CodeQL security-experimental | 2/2 | 2/20 | 0 |
| Semgrep p/bandit | 2/2 | 2/20 | 0 |
| Semgrep p/python | 1/2 | 3/20 | 0 |
| Semgrep p/default | 1/2 | 3/20 | 0 |
| Semgrep p/secrets | 0/2 | 1/20 | 0 |
| Semgrep p/security-audit | 0/2 | 0/20 | 0 |

The four that were caught:

| Misuse | Caught by | Rule that fired |
|---|---|---|
| RSA-1024 fallback (`oqs_negotiation.py:31`) | every CodeQL suite, bandit, p/python | classical key-size check |
| `chmod 0o666` on a key file (`pyca_keys.py:46`) | CodeQL (all but default setup), p/python | generic file-permission check |
| Fixed AES-GCM nonce after KEM (`pyca_keys.py:59`) | p/python, p/default, p/secrets | constant used as an AEAD nonce |
| `assert verify(...)` (`oqs_negotiation.py:48`) | bandit B101 | flags every `assert` |

Missed by all nine rulesets:

- shared secret or decapsulation key sent over a socket
- `verify()` result ignored, or `InvalidSignature` caught and swallowed
- public key taken from the untrusted message being verified
- peer-chosen KEM (downgrade)
- pre-standard Kyber512
- `oqs` objects never freed
- hardcoded ML-KEM seed or ML-DSA secret key
- `random.randbytes` used as a key seed
- private key logged, or written to disk unencrypted
- shared secret truncated to 32 bits


## What's in the repo

| Path | Contents |
|---|---|
| `testbed/pyca/pyca_app.py` | ML-KEM handshake and ML-DSA verification misuses (MISUSE 1–4) |
| `testbed/pyca/pyca_keys.py` | key generation, storage and KEM-output misuses (MISUSE 5–11) |
| `testbed/oqs/kem_client.py` | liboqs KEM and signature misuses |
| `testbed/oqs/oqs_negotiation.py` | algorithm downgrade, legacy Kyber, RSA fallback, hardcoded key, `assert` verification |
| `testbed/controls/` | classical bugs (ECB mode, MD5 for passwords) that scanners should flag |
| `scripts/run_scans.sh` | runs each Semgrep pack and CodeQL suite and writes SARIF to `results/` |
| `scripts/score.py` | matches the SARIF findings to the labels and writes `results/scorecard.md` |

## Labels

Each test case is marked with a comment on the line where it happens:

- `# MISUSE n: ...` marks a seeded PQC mistake.
- `# OK: ...` marks the correct version of the same code. Any finding here is a false positive.
- `# CONTROL: ...` marks a classical bug that any working scan should catch.


## Running the scans

You need `semgrep` and `codeql` (with the `codeql/python-queries` pack) on your PATH. The crypto
libraries don't need to be installed, because the scanners only read the code.

```bash
./scripts/run_scans.sh
```

To re-score the existing results without scanning again:

```bash
python3 scripts/score.py
```

## References

1. National Security Agency, "Immediate Actions to Push Toward Post-Quantum," December 2026. LINK
2. M. Egele, D. Brumley, Y. Fratantonio, C. Kruegel, "An Empirical Study of Cryptographic Misuse
   in Android Applications," ACM CCS 2013. LINK
3. D. Lazar, H. Chen, X. Wang, N. Zeldovich, "Why does cryptographic software fail? A case study
   and open problems," APSys 2014. LINK
4. AUTHORS, "When Security Meets Usability: An Empirical Investigation of Post-Quantum
   Cryptography APIs," USEC 2026. LINK
5. Y. Li et al., "Combining Securely Is Hard: Understanding Security Risks in Hybrid
   Post-Quantum KEM Implementations," IACR ePrint 2026/3182. LINK

## License

See [LICENSE](LICENSE).