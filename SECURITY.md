# Security Policy

PlySec is a security tool, so we take reports about PlySec itself seriously.

## Reporting a vulnerability

Please report suspected vulnerabilities in PlySec privately through
[GitHub private vulnerability reporting](https://github.com/bloriner/plysec/security/advisories/new)
instead of opening a public issue.

Include, if you can:

- the PlySec version (`plysec version`),
- a minimal reproduction (a small sample file or command that triggers the issue),
- the impact you believe it has.

## Scope notes

- PlySec's scanner is static analysis. A missed finding or a false positive is
  a bug worth reporting, but it is not by itself a vulnerability in PlySec.
- Reports about code that PlySec *scans* (for example, weak crypto in a
  third-party project) belong with that project's maintainers, not here.
- The `Vault` module composes standard AEAD primitives from the
  `cryptography` library. If you find a flaw in how PlySec composes them
  (nonce handling, key derivation, envelope parsing), that is in scope.

## Supported versions

Only the latest release is supported. Please upgrade before reporting.
