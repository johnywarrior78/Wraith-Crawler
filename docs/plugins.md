# Plugins

Plugins declare a pentest phase and stage, the security question they answer, required/produced data capabilities, profiles, external-tool identity, OWASP/CWE mappings, automation level, and validation strength. States are `completed`, `partial`, `failed`, `timed_out`, `not_applicable`, and `blocked`; failures use the structured reason taxonomy in `enums.py`.

Built-in capabilities include seed HTTP validation, TLS, HTML/endpoint/forms/JavaScript discovery, JavaScript retrieval and deterministic reference extraction, security headers, session-cookie analysis, CORS behavior, HTTP methods, technology and CMS fingerprints, bounded directory-listing checks, error/API/debug exposure, robots/sitemaps, curated sensitive files, source maps, known-format secrets, parameter risk queues, GraphQL introspection, WebSocket discovery, open-redirect validation, bounded SQL-injection and inert HTML-injection confirmation, optional evidence-gated SSRF and IDOR/BOLA confirmation, and safe manual-review candidates when confirmation prerequisites are unavailable.

Focused detection plugins:

| Plugin | Evidence and safety contract |
| --- | --- |
| `cookie_security` | Parses cookie names and attributes from the seed response, classifies common authentication/session names, checks Secure/HttpOnly/SameSite and cookie-prefix rules, and never retains cookie values. |
| `cms_detection` | Passively correlates generator metadata, distinctive asset paths, response headers, and cookie names for WordPress, Drupal, Joomla, Magento, Shopify, Ghost, TYPO3, Umbraco, Wix, and Squarespace. Plain product-name mentions do not match. |
| `directory_listing` | Sequentially checks the root and directory candidates derived from discovered in-scope paths. It performs no wordlist brute force, follows no redirects, samples at most 1 MiB per response, requires multiple index markers, and checks no more than 10 candidates with a five-second per-request ceiling. |
| `management_interfaces` | Checks a fixed set of 11 common management, health, debug, metrics, and server-status paths plus the seed default page. It rejects custom soft-404 responses and requires a product-specific response signature before creating a finding. |
| `sql_injection_validation` | Repeats the baseline before testing. It confirms only a newly introduced DBMS error signature or a stable numeric true/false response oracle. It performs no timing test, stacked statement, enumeration, extraction, or write. |
| `reflection_analysis` | Starts with an alphanumeric reflection marker. For HTML responses it may inject a non-executable `<wraith-probe>` custom element; a parsed exact element confirms HTML injection, not JavaScript execution. Encoded or context-ambiguous reflection remains manual review. |
| `secret_exposure` | Redacts every value. A complete private-key block, storage connection with account key, or URI containing explicit user/password material confirms public exposure without attempting authentication; other format matches remain suspected. |
| `ssrf_validation` | Sends a unique public HTTPS callback URL through at most five SSRF candidates. It confirms only an exact token reported by the operator-controlled poll API. Callback/poll hosts must resolve exclusively to public addresses; no internal or metadata address is tested. |
| `idor_validation` | Uses two distinct dedicated test identities and declared owned object IDs against at most three seed-origin candidates. It performs only read-only GETs and requires owner, cross-identity, other-owned-object, anonymous, and nonexistent-object controls before confirmation. |
| `ssti_validation` | In `active_safe`, confirms only when two distinct harmless integer multiplications are evaluated through the same GET parameter. It never traverses template objects or invokes functions. |
| `crlf_validation` | In `active_safe`, injects one unique inert response header with cache-busting and `no-store` controls. It performs no redirect, cookie, body, or cache-poisoning payload. |
| `xxe_validation` | In `active_safe`, submits one operator-approved XML fixture and confirms only an exact public callback token. Local files, internal networks, entity expansion, and response extraction are prohibited. |
| `traversal_canary_validation` | In `active_safe`, requests only an operator-created Wraith canary and requires baseline and nonexistent-file controls. It never chooses an operating-system or application file. |
| `jwt_validation` | In `active_safe`, uses a dedicated signed JWT on an approved read-only HTTPS endpoint. It requires an invalid-signature `401/403` control before confirming acceptance of unchanged claims with `alg: none`. |

The shared inventory is enriched by DNS and HTTP reconnaissance, HTML/forms, Katana, JavaScript, source maps, robots/sitemaps, OpenAPI/Swagger, and GraphQL. Parameter classification queues bounded XSS, SQL injection, SSRF, redirect, traversal/file, and IDOR/BOLA work without asserting exploitability from a parameter name alone.

External adapters include:

| Plugin | Safety and input contract |
| --- | --- |
| ProjectDiscovery HTTPX | Resolves and identifies the ProjectDiscovery binary; always accepts the seed URL. |
| Katana | Bounded depth, concurrency, rate, timeout; never gates unrelated plugins. |
| Nuclei | Origin-deduplicated automatic mode; excludes DoS, fuzz, brute-force, intrusive, and destructive tags. |
| Nikto | Stable types map to canonical taxonomy; unknown observations enter manual review. |
| Retire.js | Runs only on safely downloaded in-scope JavaScript. |
| Dalfox | Receives prepared XSS parameter candidates only, inserts a missing query value, supports v2/v3 structured results, accepts only verified (`V`) results as confirmed, and stops within a shared plugin time budget. |
| SQLMap | Inserts a missing query value and runs level 1/risk 1/single-thread boolean/error (`BE`) detection only. It uses isolated temporary state, performs no dumping or destructive actions, parses confirmed injection blocks, and stops within a shared plugin time budget. |

Valid JSONL preceding a timeout or malformed line is retained as trustworthy partial output. Missing optional binaries disable only their plugin. Tool path/version, phase, duration, targets, tests, findings, errors, timeout, skip reason, next tests, and attacker capabilities are stored with each execution.

To add a plugin, subclass `AssessmentPlugin`, define a unique name and capability contract, return `PluginResult`, register it, add parser fixtures and failure-isolation tests, and document evidence/validation limitations.
