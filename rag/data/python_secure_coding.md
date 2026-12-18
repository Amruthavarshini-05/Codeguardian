# Python secure coding guide

## Building SQL queries safely in Python
<!-- meta: topic=sql; language=python; cwe_id=CWE-89; source=https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html -->
Never build SQL with f-strings, % formatting, str.format or + concatenation. DB-API drivers accept parameters separately from the statement: sqlite3 uses ? placeholders, psycopg and mysql drivers use %s placeholders, and the values go in a tuple as the second argument to cursor.execute. Table and column names cannot be parameters, so map them through an allow-list dictionary. With SQLAlchemy use text() with bound parameters or the ORM query API.

## Running external commands safely
<!-- meta: topic=subprocess; language=python; cwe_id=CWE-78; source=https://docs.python.org/3/library/subprocess.html#security-considerations -->
Call subprocess.run with a list of arguments and shell=False (the default). Do not pass user input to os.system, os.popen or shell=True. If a shell is unavoidable, quote each argument with shlex.quote, but prefer redesigning to avoid the shell. Validate inputs such as file names against an allow-list and set a timeout.

## Deserialisation and YAML
<!-- meta: topic=deserialisation; language=python; cwe_id=CWE-502; source=https://docs.python.org/3/library/pickle.html -->
The pickle documentation warns that unpickling can execute arbitrary code; only unpickle data you produced and protected. For data exchange use json, and for YAML use yaml.safe_load. Cookies, cache entries and message-queue payloads are untrusted input.

## Secrets management
<!-- meta: topic=secrets; language=python; cwe_id=CWE-798; source=https://learn.microsoft.com/en-us/azure/key-vault/general/overview -->
Keep secrets out of code and images. On Azure use managed identities with DefaultAzureCredential so that no secret is needed, and Azure Key Vault (SecretClient) for third-party secrets. Read configuration from environment variables injected from Key Vault references. Add Gitleaks to pre-commit and CI.

## Password hashing and cryptography
<!-- meta: topic=crypto; language=python; cwe_id=CWE-327; source=https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html -->
Do not hash passwords with md5, sha1 or a single round of sha256. Use argon2-cffi, bcrypt, or hashlib.scrypt with a random salt. Use hashlib.sha256 for checksums, secrets.token_urlsafe for tokens, and hmac.compare_digest for constant-time comparison.

## TLS and HTTP clients
<!-- meta: topic=tls; language=python; cwe_id=CWE-295; source=https://requests.readthedocs.io/en/latest/user/advanced/#ssl-cert-verification -->
requests and httpx verify certificates by default. Never set verify=False in committed code; point verify at a CA bundle for private certificate authorities. Always set timeouts on outbound calls.

## Error handling and resources
<!-- meta: topic=error-handling; language=python; cwe_id=CWE-390; source=https://docs.python.org/3/tutorial/errors.html -->
Catch specific exceptions, log them with context, and re-raise when the caller must know. Avoid bare except and except-pass. Use with statements for files, sockets, locks and database connections so they are released even when an exception occurs (CWE-775).

## None handling
<!-- meta: topic=null-handling; language=python; cwe_id=CWE-476; source=https://docs.python.org/3/library/stdtypes.html#dict.get -->
dict.get returns None when the key is missing unless a default is supplied; re.match and re.search return None when there is no match. Check the result before calling methods on it, or provide a default such as data.get("name", "").

## File paths
<!-- meta: topic=paths; language=python; cwe_id=CWE-22; source=https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html -->
Resolve user-supplied paths with pathlib.Path(base, name).resolve() and verify the result is inside the base directory before opening it. Generate server-side names for uploaded files.
