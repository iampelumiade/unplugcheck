# Security policy

## Reporting a vulnerability

Please report security issues privately using GitHub's
**"Report a vulnerability"** (private vulnerability reporting) on this repository.
Do not open a public issue for a vulnerability.

We aim to acknowledge reports within 5 working days and to agree a disclosure date with you.
Reporters are credited in the release notes unless they prefer otherwise.

## Scope

In scope: anything that makes unplugcheck write to the host, make a network call, leak
secret values into its reports, or crash or hang on crafted input (for example malformed
GGUF or safetensors files or configuration).

Out of scope: findings about the third-party products unplugcheck inspects; please report
those to their vendors.

## Supported versions

Only the latest release receives security fixes during pre-1.0 development.
