# Security and Scope Model

Wraith Crawler is for explicit operator-authorized targets. The seed host is in scope; subdomains, third-party hosts, additional ports, and excluded paths are not implicitly authorized. All discovered URLs pass through `ScopeManager` before inventory or active work.

Default behavior prohibits denial-of-service payloads, uncontrolled wordlists, destructive writes, brute force, credential stuffing, database dumping, persistence, lateral movement, and unconfigured credential use. SSRF handling never probes loopback, private, link-local, multicast, reserved, or cloud-metadata address space. Optional SSRF confirmation uses only an operator-controlled public HTTPS callback whose hostname is checked for exclusively public resolution.

Active confirmation remains detection-only. Built-in SQL injection validation uses repeated baselines, a single quote error differential, and paired numeric true/false predicates; it does not use timing delays, UNION extraction, stacked statements, or enumeration. HTML injection uses a non-executable custom element and does not claim XSS unless Dalfox independently returns a verified result. External validators share a hard per-plugin time budget so completed results survive when later candidates exhaust the remaining time.

The explicitly selected `active_safe` profile inherits deep coverage and adds five bounded validators. SSTI performs integer arithmetic only. CRLF injects one inert non-cacheable header. XXE resolves one public HTTPS entity through an approved non-mutating XML fixture. Traversal retrieves only an operator-created Wraith canary. JWT validation uses unchanged dedicated-account claims against an approved read-only endpoint. Request smuggling, resource exhaustion, race testing, cache poisoning, key cracking, arbitrary file retrieval, command execution, stored payloads, and executable uploads remain prohibited.

Secrets use redacted fingerprints and are never validated against unrelated or third-party services. Complete credential-bearing material can confirm public exposure while service validity remains explicitly untested. HTTP snapshots are bounded in size. External tools run without a shell, with explicit arguments, rate, concurrency, timeout, retry, depth, and candidate limits.

Optional IDOR/BOLA confirmation uses only two operator-supplied dedicated test identities, their declared synthetic object IDs, and read-only GET requests on the seed origin. It does not follow redirects or perform creates, updates, deletes, bulk enumeration, or identifier guessing. Owner, cross-identity, anonymous, other-owned-object, and nonexistent-object controls are required. Authentication values, object IDs, callback tokens, and active-validation URLs are excluded from persisted configuration and evidence.

Application passwords use Argon2id. Sessions use random opaque tokens stored only as SHA-256 digests, expire, support logout/revocation, and use Secure/HttpOnly/SameSite cookies. Cookie-authenticated mutations require a CSRF token. Failed logins trigger a temporary lock. Admin, analyst, and viewer roles enforce API actions.

Structured logs redact password, authorization, cookie, token, secret, and API-key fields. Runtime database and Metabase secrets are outside source control with restrictive filesystem permissions.

Scanner cookie evidence records names and security attributes only. Cookie values are retained solely in the ephemeral in-memory response snapshot needed by the active scan and are redacted before response headers or observations are persisted.
