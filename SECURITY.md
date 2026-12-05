# Security policy

People use pq-doctor to decide whether their traffic is protected, so **a wrong verdict is a security bug**, not just a bug. Examples:

- a row says post-quantum when that connection actually negotiates a classical key exchange;
- a pinned classical configuration (nginx `ssl_ecdh_curve`, `KexAlgorithms`, ...) is missed and the row stays green;
- pq-doctor sends anything beyond a handshake or its documented trace request (credentials, tokens, application data);
- the Kubernetes mode needs, or uses, more than `list` on Services and Ingresses, or leaks the service-account token;
- `docker` mode leaves its copy behind in a container, writes anywhere other than `/tmp/.pq-doctor`, or runs anything other than pq-doctor inside it;
- a remedy from `heal` would weaken security if followed (for example, disabling verification or downgrading TLS);
- crafted server responses (TLS, SSH banners, SMTP replies, Kubernetes API bodies, log lines) crash pq-doctor or make it hang past its timeout.

## Reporting a vulnerability

**Please don't open a public issue.** Report it privately through GitHub: go to the repository's [Security tab](https://github.com/fakiolinho/pq-doctor/security/advisories/new) and choose "Report a vulnerability".

Please include:

- what the problem is, and which row or mode gives the wrong answer;
- how to reproduce it: the target (or a minimal server config), the command, and the output (`--json` helps);
- the pq-doctor version (`pq-doctor --version`) and operating system.

## What happens next

- We aim to acknowledge reports within 3 working days.
- We'll confirm the problem, agree on a disclosure timeline with you (normally within 90 days), and keep you informed.
- Fixes are released as a new version with a GitHub security advisory. We credit reporters unless they prefer not to be named.

## Supported versions

pq-doctor is pre-1.0. Only the latest release gets security fixes.

## Known limits that are not vulnerabilities

These are documented in [How pq-doctor decides](https://fakiolinho.github.io/pq-doctor/concepts/how-it-works/#known-limits):

- **Key exchange only.** Certificates and signatures are reported, not graded. A classical certificate is not a wrong verdict.
- **Certificates are not validated by probes**, on purpose. pq-doctor answers which key exchange is used, not who the server is.
- **Inferred rows are inferences.** Rows marked "inferred" come from version numbers; a custom build can differ.
- **One vantage point.** A probe reports what pq-doctor's client negotiated. Clients on other paths can get something else; `pq-doctor logs` measures that.
