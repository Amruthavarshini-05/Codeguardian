# OWASP Top 10 (2021) - secure coding summary

## A01:2021 Broken Access Control
<!-- meta: owasp_id=A01:2021; topic=access-control; language=any; source=https://owasp.org/Top10/A01_2021-Broken_Access_Control/ -->
Access control decides which user may act on which resource. Failures include missing authorisation checks on server endpoints, insecure direct object references (changing an id in the URL to read another user's data), path traversal to files outside an allowed directory (CWE-22), and trusting role flags sent by the client. Deny by default, enforce checks on the server for every request, resolve file paths and verify they stay under an allowed root, and log access-control failures.

## A02:2021 Cryptographic Failures
<!-- meta: owasp_id=A02:2021; topic=crypto; language=any; source=https://owasp.org/Top10/A02_2021-Cryptographic_Failures/ -->
Sensitive data must be protected in transit and at rest. Common weaknesses are broken or weak hash algorithms such as MD5 and SHA-1 (CWE-327), fast unsalted hashes for passwords, predictable random numbers for tokens (CWE-330), and disabled TLS certificate validation (CWE-295). Use TLS everywhere with verification on, store passwords with an adaptive salted function (bcrypt, scrypt, Argon2, PBKDF2), use the secrets module for tokens and keep keys in a managed vault.

## A03:2021 Injection
<!-- meta: owasp_id=A03:2021; topic=injection; language=any; source=https://owasp.org/Top10/A03_2021-Injection/ -->
Injection happens when untrusted data is sent to an interpreter as part of a command or query: SQL injection (CWE-89), OS command injection (CWE-78), code injection through eval (CWE-95) and cross-site scripting (CWE-79). The root cause is mixing code and data with string building. Prevent it with parameterised queries or a safe ORM API, argument lists instead of shell strings, allow-list validation of input, and context-aware output encoding.

## A04:2021 Insecure Design
<!-- meta: owasp_id=A04:2021; topic=design; language=any; source=https://owasp.org/Top10/A04_2021-Insecure_Design/ -->
Insecure design covers missing or ineffective security controls that no amount of correct implementation can fix, such as no rate limiting on authentication or no threat model for business flows. Use threat modelling, secure design patterns, and unit and integration tests that assert security requirements.

## A05:2021 Security Misconfiguration
<!-- meta: owasp_id=A05:2021; topic=configuration; language=any; source=https://owasp.org/Top10/A05_2021-Security_Misconfiguration/ -->
Misconfiguration includes debug mode enabled in deployed applications (CWE-489), verbose error pages with stack traces, default accounts, unnecessary features, services bound to all interfaces (CWE-605) and permissive cloud storage. Use a repeatable hardened configuration, keep debug off by default, and review configuration in code review.

## A06:2021 Vulnerable and Outdated Components
<!-- meta: owasp_id=A06:2021; topic=dependencies; language=any; source=https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/ -->
Applications inherit vulnerabilities from libraries they depend on (CWE-1395). Keep an inventory of dependencies and versions, pin versions, monitor advisories (for Python: pip-audit using the PyPI and OSV databases), and upgrade to fixed versions promptly. Remove unused dependencies.

## A07:2021 Identification and Authentication Failures
<!-- meta: owasp_id=A07:2021; topic=authentication; language=any; source=https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/ -->
Authentication failures include hard-coded credentials in source code (CWE-798), weak password storage, missing multi-factor authentication and session identifiers that do not expire. Never commit secrets; load them at runtime from a secret store such as Azure Key Vault or use managed identities so that no secret exists at all. Rotate any secret that was ever committed.

## A08:2021 Software and Data Integrity Failures
<!-- meta: owasp_id=A08:2021; topic=integrity; language=any; source=https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/ -->
Integrity failures include insecure deserialisation of untrusted data (CWE-502), for example Python pickle or yaml.load with an unsafe loader, which can execute code while loading. Use data-only formats such as JSON with schema validation, yaml.safe_load, and verify signatures of updates and artefacts.

## A09:2021 Security Logging and Monitoring Failures
<!-- meta: owasp_id=A09:2021; topic=logging; language=any; source=https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/ -->
Without logging and alerting, breaches go unnoticed. Log authentication events and access-control failures with enough context, never log secrets or personal data, protect log integrity and alert on suspicious patterns. Silently swallowed exceptions (CWE-390) also hide failures.

## A10:2021 Server-Side Request Forgery
<!-- meta: owasp_id=A10:2021; topic=ssrf; language=any; source=https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/ -->
SSRF occurs when an application fetches a URL supplied by the user without validation, letting attackers reach internal services or cloud metadata endpoints (CWE-918). Validate and allow-list destination hosts and schemes, and block internal address ranges at the network layer.
