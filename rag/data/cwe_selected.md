# Selected CWE entries

## CWE-89: SQL Injection
<!-- meta: cwe_id=CWE-89; severity_hint=critical; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/89.html; owasp_id=A03:2021 -->
Improper neutralisation of special elements in an SQL command. When a query string is assembled from user input with formatting or concatenation, an attacker can change the query, read or modify data, or bypass authentication. Mitigation: bound parameters (placeholders) for every value, ORM query APIs, least-privilege database accounts, and allow-list validation for identifiers such as column names.

## CWE-78: OS Command Injection
<!-- meta: cwe_id=CWE-78; severity_hint=critical; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/78.html; owasp_id=A03:2021 -->
Building a shell command from external input lets an attacker append commands with metacharacters such as ; | && or backticks. Python os.system, os.popen and subprocess with shell=True are the usual sinks. Mitigation: pass an argument list to subprocess.run with shell=False, validate input against an allow-list, and prefer library functions over shell utilities.

## CWE-95: Eval Injection
<!-- meta: cwe_id=CWE-95; severity_hint=critical; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/95.html; owasp_id=A03:2021 -->
Passing dynamic input to eval or exec runs attacker-supplied code with the privileges of the application. Mitigation: never evaluate input; use ast.literal_eval for literals, json for data, or an explicit parser.

## CWE-798: Use of Hard-coded Credentials
<!-- meta: cwe_id=CWE-798; severity_hint=critical; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/798.html; owasp_id=A07:2021 -->
Passwords, API keys, tokens or private keys written in source code or configuration committed to version control are exposed to everyone with repository access and remain in history. Mitigation: remove and rotate the credential, load secrets at runtime from Azure Key Vault or environment configuration, prefer managed identities, and run secret scanning (Gitleaks) in pre-commit and CI.

## CWE-327: Use of a Broken or Risky Cryptographic Algorithm
<!-- meta: cwe_id=CWE-327; severity_hint=major; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/327.html; owasp_id=A02:2021 -->
MD5 and SHA-1 have practical collision attacks and are far too fast for password storage. Mitigation: SHA-256 or SHA-3 for integrity; bcrypt, scrypt, Argon2 or PBKDF2 with a salt for passwords; vetted libraries only.

## CWE-502: Deserialization of Untrusted Data
<!-- meta: cwe_id=CWE-502; severity_hint=major; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/502.html; owasp_id=A08:2021 -->
Deserialisers that can instantiate arbitrary objects (pickle, marshal, yaml.load with the full loader) execute code embedded in malicious input. Mitigation: use JSON or another data-only format with schema validation, yaml.safe_load, and sign data whose integrity matters.

## CWE-295: Improper Certificate Validation
<!-- meta: cwe_id=CWE-295; severity_hint=major; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/295.html; owasp_id=A02:2021 -->
Disabling TLS verification (requests verify=False) allows man-in-the-middle interception. Mitigation: keep verification enabled and configure a custom CA bundle when needed.

## CWE-1395: Dependency on Vulnerable Third-Party Component
<!-- meta: cwe_id=CWE-1395; severity_hint=major; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/1395.html; owasp_id=A06:2021 -->
The product depends on a third-party library version with a known vulnerability. Mitigation: upgrade to the fixed version reported by the advisory, pin versions and audit dependencies continuously.

## CWE-489: Active Debug Code
<!-- meta: cwe_id=CWE-489; severity_hint=major; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/489.html; owasp_id=A05:2021 -->
Debug features left enabled in deployable code (for example Flask debug=True) expose interactive consoles, stack traces and configuration. Mitigation: disable debug by default and enable it only through local configuration.

## CWE-330: Use of Insufficiently Random Values
<!-- meta: cwe_id=CWE-330; severity_hint=minor; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/330.html; owasp_id=A02:2021 -->
The random module is predictable and must not generate tokens, passwords or session ids. Mitigation: use the secrets module.

## CWE-22: Path Traversal
<!-- meta: cwe_id=CWE-22; severity_hint=critical; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/22.html; owasp_id=A01:2021 -->
Building file paths from input without normalisation lets ../ sequences escape the intended directory. Mitigation: resolve the path and verify it remains under an allowed root.

## CWE-476: NULL Pointer Dereference
<!-- meta: cwe_id=CWE-476; severity_hint=major; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/476.html -->
In Python this appears as using the result of dict.get, re.match or a database lookup that can be None, causing AttributeError or TypeError at runtime. Mitigation: check for None, supply a default value, or raise a clear error.

## CWE-193: Off-by-one Error
<!-- meta: cwe_id=CWE-193; severity_hint=major; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/193.html -->
A loop bound or index that is one too large or too small, such as range(len(items) + 1) or items[len(items)], raises IndexError or skips data. Mitigation: iterate over items directly or use range(len(items)), and add boundary tests.

## CWE-775: Missing Release of File Descriptor or Handle after Effective Lifetime
<!-- meta: cwe_id=CWE-775; severity_hint=major; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/775.html -->
Files, sockets or connections opened without being closed leak operating-system handles and can lose buffered writes. Mitigation: use a with statement (context manager) or close in finally.

## CWE-390: Detection of Error Condition Without Action
<!-- meta: cwe_id=CWE-390; severity_hint=minor; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/390.html; owasp_id=A09:2021 -->
An except block that only passes hides failures and makes incidents impossible to diagnose. Mitigation: handle the error, log it, or let it propagate.

## CWE-396: Declaration of Catch for Generic Exception
<!-- meta: cwe_id=CWE-396; severity_hint=minor; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/396.html -->
A bare except catches everything including SystemExit and KeyboardInterrupt. Mitigation: catch the specific exception types expected.

## CWE-561: Dead Code
<!-- meta: cwe_id=CWE-561; severity_hint=info; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/561.html -->
Code that can never execute (after return or raise) confuses readers and hides intent. Mitigation: delete it.

## CWE-1164: Irrelevant Code
<!-- meta: cwe_id=CWE-1164; severity_hint=info; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/1164.html -->
Unused imports and variables add noise and slow down review. Mitigation: remove them; enable a linter in pre-commit.

## CWE-1121: Excessive McCabe Cyclomatic Complexity
<!-- meta: cwe_id=CWE-1121; severity_hint=info; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/1121.html -->
Functions with many decision points are hard to test and change. Mitigation: split into smaller functions and use early returns.

## CWE-1064: Invokable Control Element with Signature Containing an Excessive Number of Parameters
<!-- meta: cwe_id=CWE-1064; severity_hint=info; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/1064.html -->
Functions with many parameters are hard to call correctly. Mitigation: group parameters into a dataclass or object.

## CWE-1124: Excessively Deep Nesting
<!-- meta: cwe_id=CWE-1124; severity_hint=info; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/1124.html -->
Deeply nested conditionals and loops are hard to follow. Mitigation: guard clauses, early returns and helper functions.

## CWE-1041: Use of Redundant Code
<!-- meta: cwe_id=CWE-1041; severity_hint=info; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/1041.html -->
Duplicated logic must be fixed in several places and drifts apart. Mitigation: extract a shared function.

## CWE-1108: Excessive Reliance on Global Variables
<!-- meta: cwe_id=CWE-1108; severity_hint=info; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/1108.html -->
Mutating module-level globals couples functions and breaks thread safety. Mitigation: pass state explicitly or encapsulate it in an object.

## CWE-605: Multiple Binds to the Same Port
<!-- meta: cwe_id=CWE-605; severity_hint=minor; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/605.html; owasp_id=A05:2021 -->
Binding services to 0.0.0.0 exposes them on every interface. Mitigation: bind to the required interface and rely on network policy.

## CWE-79: Cross-site Scripting
<!-- meta: cwe_id=CWE-79; severity_hint=critical; topic=weakness; language=any; source=https://cwe.mitre.org/data/definitions/79.html; owasp_id=A03:2021 -->
Untrusted data written into HTML without context-aware encoding executes as script in the victim's browser. Mitigation: template auto-escaping, output encoding and a Content Security Policy.
