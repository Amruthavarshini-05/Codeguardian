# Organisation coding standards (sample)

## ORG-SEC-001 Parameterised data access
<!-- meta: rule_id=ORG-SEC-001; mandatory=true; topic=sql; language=python; cwe_id=CWE-89; source=internal://standards/ORG-SEC-001 -->
All database access must use bound parameters or the approved ORM. String-built SQL is rejected at review regardless of where the input comes from.

## ORG-SEC-002 No secrets in repositories
<!-- meta: rule_id=ORG-SEC-002; mandatory=true; topic=secrets; language=any; cwe_id=CWE-798; source=internal://standards/ORG-SEC-002 -->
Credentials, keys and connection strings must never be committed. Services use managed identity; remaining secrets live in Azure Key Vault. A committed secret must be rotated within 24 hours.

## ORG-SEC-003 Approved cryptography
<!-- meta: rule_id=ORG-SEC-003; mandatory=true; topic=crypto; language=any; cwe_id=CWE-327; source=internal://standards/ORG-SEC-003 -->
Only SHA-256 or stronger for hashing, Argon2id or bcrypt for passwords, AES-GCM for encryption, and TLS 1.2 or newer. MD5 and SHA-1 are forbidden for security purposes.

## ORG-SEC-004 No shell execution with input
<!-- meta: rule_id=ORG-SEC-004; mandatory=true; topic=subprocess; language=python; cwe_id=CWE-78; source=internal://standards/ORG-SEC-004 -->
Commands are executed with argument lists and shell=False. os.system and os.popen are not allowed in production code.

## ORG-SEC-005 Safe deserialisation
<!-- meta: rule_id=ORG-SEC-005; mandatory=true; topic=deserialisation; language=python; cwe_id=CWE-502; source=internal://standards/ORG-SEC-005 -->
pickle, marshal and yaml.load are not allowed on data that crosses a trust boundary. Use JSON with schema validation or yaml.safe_load.

## ORG-DEP-001 Dependency policy
<!-- meta: rule_id=ORG-DEP-001; mandatory=true; topic=dependencies; language=any; cwe_id=CWE-1395; source=internal://standards/ORG-DEP-001 -->
Dependencies are pinned. Known-vulnerable versions with an available fix must be upgraded before merge (major findings block the PR).

## ORG-ERR-001 Error handling
<!-- meta: rule_id=ORG-ERR-001; mandatory=true; topic=error-handling; language=python; cwe_id=CWE-390; source=internal://standards/ORG-ERR-001 -->
Exceptions are caught specifically, logged with the correlation id and either handled or re-raised. Empty except blocks are not permitted.

## ORG-LOG-001 Logging
<!-- meta: rule_id=ORG-LOG-001; mandatory=true; topic=logging; language=any; source=internal://standards/ORG-LOG-001 -->
Use structured logging. Never log secrets, tokens or personal data; mask them.

## ORG-STY-001 Naming
<!-- meta: rule_id=ORG-STY-001; mandatory=false; topic=naming; language=python; source=internal://standards/ORG-STY-001 -->
Functions and variables use snake_case, classes use PascalCase, constants use UPPER_CASE.

## ORG-STY-002 Function size and complexity
<!-- meta: rule_id=ORG-STY-002; mandatory=false; topic=maintainability; language=python; cwe_id=CWE-1121; source=internal://standards/ORG-STY-002 -->
Functions should stay under 60 lines, 6 parameters, cyclomatic complexity 10 and 4 levels of nesting. Duplicated logic should be extracted.

## ORG-RES-001 Resource handling
<!-- meta: rule_id=ORG-RES-001; mandatory=true; topic=resources; language=python; cwe_id=CWE-775; source=internal://standards/ORG-RES-001 -->
Files, sockets and connections are opened with context managers.
