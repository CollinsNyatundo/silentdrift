# Security Policy

## Supported Versions
| Version | Supported |
| :---: | :---: |
| `2.4.x` (`2.x`) | Yes |
| `1.2.x` | Security fixes only |
| `< 1.2` | No |

## Reporting a Vulnerability
Please report security vulnerabilities responsibly by emailing **cnyagakan@gmail.com** with `[SilentDrift Security]` in the subject line. Include reproduction steps, affected component, and expected vs. observed behavior. Do not open public GitHub issues for undisclosed vulnerabilities.

All implemented controls and negative tests are documented in `docs/07-SECURITY-FRAMEWORK.md` and verified in CI via `tests/test_security_hardening.py`, `tests/test_v12_security_and_parity.py`, `tests/test_v230_enterprise_crypto.py`, and `tests/test_v241_audit_bugfixes.py`.
