# JavaScript and Node.js secure coding guide

## Injection in Node.js
<!-- meta: topic=injection; language=javascript; cwe_id=CWE-89; source=https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html -->
Use parameterised queries with placeholders in database drivers (for example pg uses $1, $2). Avoid child_process.exec with user input; use execFile or spawn with an argument array. Never pass input to eval, new Function or setTimeout with a string.

## Cross-site scripting in front-end code
<!-- meta: topic=xss; language=javascript; cwe_id=CWE-79; source=https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html -->
Prefer textContent over innerHTML, rely on framework auto-escaping, and sanitise any HTML that must be rendered with a vetted library. Add a Content Security Policy.

## Secrets in JavaScript
<!-- meta: topic=secrets; language=javascript; cwe_id=CWE-798; source=https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html -->
Anything shipped to the browser is public. Keep keys on the server, read them from environment variables populated by a secret store, and scan commits for secrets.
