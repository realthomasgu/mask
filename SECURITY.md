# Security

Mask sits between your tools and a cloud model. A bug here can send private data to a provider, so report it in private.

## Report a vulnerability

Open a private advisory on GitHub: <https://github.com/realthomasgu/mask/security/advisories/new>

Keep leaks out of public issues. In the advisory, include:

- the output of `mask --version` and your OS
- the tool you ran through Mask
- steps to reproduce, with synthetic data in place of real values

## In scope

- The upstream receives a value that Mask detected.
- Mask writes a real value to disk, for example in a log or a cache entry.
- A web page or another machine reaches the proxy on 127.0.0.1.
- A reply carries a real value from a different request.

## Known limits

Mask does not protect against malware on your machine or text inside images and PDFs. `docs/THREAT_MODEL.md` will list each limit before v0.1.0.

A detector that misses a value is a bug. File it as a normal issue with synthetic data.

## Supported versions

Fixes land on the latest release. Mask has no release yet.
