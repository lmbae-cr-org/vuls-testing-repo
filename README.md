# Vulnerable Testing Repository

This repository contains intentionally vulnerable code for testing security scanning tools.

**WARNING: This code contains deliberate security vulnerabilities. Do NOT use in production.**

## Vulnerability Categories

### OWASP Top 10
- **A01: Broken Access Control** - Path traversal, open redirects, mass assignment
- **A02: Cryptographic Failures** - Weak hashing (MD5), hardcoded secrets, ECB mode encryption, disabled TLS verification
- **A03: Injection** - SQL injection, command injection, LDAP injection, XSS, template injection, XXE
- **A04: Insecure Design** - No rate limiting, timing attacks, predictable tokens
- **A05: Security Misconfiguration** - Debug mode, exposed stack traces, permissive CORS
- **A06: Vulnerable Components** - Unpinned dependencies
- **A07: Authentication Failures** - Weak passwords, JWT algorithm none, insecure session management
- **A08: Data Integrity Failures** - Insecure deserialization (pickle, node-serialize, Java ObjectInputStream)
- **A09: Logging Failures** - Sensitive data in error messages
- **A10: SSRF** - Unvalidated URL fetching

### Additional Issues
- Hardcoded credentials and API keys
- `.env` file committed to repo
- Dockerfile running as root with exposed ports
- Insecure random number generation
- Prototype pollution (JavaScript)
- ReDoS vulnerabilities
- File upload without validation

## Languages
- Python (Flask)
- JavaScript (Express/Node.js)
- Java (Servlet)
- Go (net/http)
- Docker
