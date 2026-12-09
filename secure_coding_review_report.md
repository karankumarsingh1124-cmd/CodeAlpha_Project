# Secure Coding Review Report

## 1. Scope & Methodology
- **Target:** `vulnerable_app.py` (Python / Flask sample authentication & diagnostic endpoints)
- **Method:** Manual static code review for authentication, input handling, cryptography, configuration, and command execution risks.

## 2. Findings & Remediation

### Finding 1: SQL Injection in Authentication Query (High)
- **Issue:** User input (`username`) is interpolated directly into the SQL query string.
- **Remediation:** Use parameterized queries (`?` placeholders) so user input is treated strictly as data, not SQL syntax.

### Finding 2: Weak Password Hashing — MD5 (High)
- **Issue:** `MD5` is fast and cryptographically broken for password storage, especially without a unique salt per user.
- **Remediation:** Use a slow, salted password hashing algorithm such as `bcrypt`, `Argon2`, or `werkzeug.security.generate_password_hash` / `check_password_hash`.

### Finding 3: OS Command Injection in Diagnostic Endpoint (Critical)
- **Issue:** Passing `host` directly into a shell command allows arbitrary command execution if an attacker supplies shell metacharacters.
- **Remediation:** Avoid shell execution (`os.popen` / `shell=True`). Validate `host` against a strict allowlist/IP format and use `subprocess.run(["ping", "-n", "1", host], shell=False, check=False)`.

### Finding 4: Hardcoded Secret Key (Medium)
- **Issue:** A static secret key is hardcoded in source code.
- **Remediation:** Load secrets from environment variables (`os.environ.get("SECRET_KEY")`) and fail safely if missing in production.

### Finding 5: Debug Mode Enabled (Medium)
- **Issue:** Running with `debug=True` can expose interactive debugging tools and internal stack traces.
- **Remediation:** Disable debug mode (`debug=False`) in non-development environments.

## 3. Summary Checklist
- [x] Parameterized SQL queries
- [x] Strong salted password hashing
- [x] Safe subprocess execution without shell injection
- [x] Environment-based secret management & debug disabled