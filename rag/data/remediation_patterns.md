# Remediation patterns (before and after)

## Fix pattern: SQL injection in Python
<!-- meta: topic=remediation; language=python; cwe_id=CWE-89; source=internal://patterns/sqli -->
Before: cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
After: cursor.execute("SELECT * FROM users WHERE name = %s", (name,))   # sqlite3 uses ? instead of %s

## Fix pattern: command injection in Python
<!-- meta: topic=remediation; language=python; cwe_id=CWE-78; source=internal://patterns/cmdi -->
Before: os.system("tar czf /backups/" + name + ".tgz /data")
After: subprocess.run(["tar", "czf", f"/backups/{safe_name}.tgz", "/data"], check=True, timeout=300) with safe_name validated by re.fullmatch(r"[A-Za-z0-9_-]+", name)

## Fix pattern: hard-coded secret
<!-- meta: topic=remediation; language=python; cwe_id=CWE-798; source=internal://patterns/secrets -->
Before: DB_PASSWORD = "S3cr3t!pass"
After: DB_PASSWORD = SecretClient(vault_url, DefaultAzureCredential()).get_secret("db-password").value, or use managed identity authentication and remove the password entirely.

## Fix pattern: insecure deserialisation
<!-- meta: topic=remediation; language=python; cwe_id=CWE-502; source=internal://patterns/deserialisation -->
Before: session = pickle.loads(base64.b64decode(cookie))
After: session = json.loads(signer.unsign(cookie)) with an itsdangerous or HMAC signature check.

## Fix pattern: weak password hashing
<!-- meta: topic=remediation; language=python; cwe_id=CWE-327; source=internal://patterns/hashing -->
Before: hashlib.md5(password.encode()).hexdigest()
After: argon2.PasswordHasher().hash(password), or hashlib.scrypt(password.encode(), salt=os.urandom(16), n=2**14, r=8, p=1)

## Fix pattern: resource leak
<!-- meta: topic=remediation; language=python; cwe_id=CWE-775; source=internal://patterns/resources -->
Before: f = open(path); data = f.read()
After: with open(path, encoding="utf-8") as f: data = f.read()

## Fix pattern: None dereference
<!-- meta: topic=remediation; language=python; cwe_id=CWE-476; source=internal://patterns/none -->
Before: email = payload.get("email").lower()
After: email = (payload.get("email") or "").lower(), or raise a validation error when the field is required.

## Fix pattern: off-by-one loop
<!-- meta: topic=remediation; language=python; cwe_id=CWE-193; source=internal://patterns/off-by-one -->
Before: for i in range(len(items) + 1): total += items[i]
After: for item in items: total += item

## Fix pattern: vulnerable dependency
<!-- meta: topic=remediation; language=any; cwe_id=CWE-1395; source=internal://patterns/dependencies -->
Before: PyYAML==5.3.1
After: PyYAML==6.0.2 (any version at or above the advisory's fixed version), then re-run pip-audit.
