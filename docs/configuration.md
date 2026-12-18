# Configuration

Configuration is YAML plus explicit environment-secret overrides. Start from `config.example.yaml` and store the installed file at `/etc/wraith-crawler/config.yaml`.

Important controls include:

- database pool and connection settings;
- `quick`, `standard`, `deep`, explicitly opt-in `active_safe`, and `discovery_only` profiles;
- global request rate, target/plugin concurrency, request/tool timeouts, retries, crawl depth, endpoint and candidate limits;
- explicit external tool paths;
- optional local Ollama endpoint/model and timeout;
- Metabase URL and health timeout;
- session duration, secure-cookie policy, and environment.
- `report_output_directory`, the API's filesystem boundary for generated artifacts.
- bounded SSRF polling and two-identity IDOR validation controls.
- active-safe XML, traversal-canary, and JWT proof fixtures.
- durable campaign worker count, lease/heartbeat windows, retry bounds, and ingestion chunk size.
- optional ARTEX origin and task timeout for explicit assessment handoff.
- optional stdio MCP adapters and per-server tool allowlists.

`WRAITH_DATABASE_URL`, `WRAITH_ENVIRONMENT`, `WRAITH_LOG_LEVEL`, and `WRAITH_METABASE_URL` override YAML. `WRAITH_WORKER_COUNT` and `WRAITH_WORKER_PLUGIN_CONCURRENCY` override queue sizing; use the managed scaler instead of editing the former by hand. Protected active-validation values use the `WRAITH_SSRF_*`, `WRAITH_IDOR_*`, `WRAITH_XXE_*`, `WRAITH_TRAVERSAL_*`, and `WRAITH_JWT_*` variables documented in [Automatic SSRF and IDOR Validation](active-validation.md) and [Active-Safe Validation Profile](active-safe.md). The optional ARTEX adapter uses `WRAITH_ARTEX_ENABLED`, `WRAITH_ARTEX_URL`, `WRAITH_ARTEX_USERNAME`, and the protected `WRAITH_ARTEX_PASSWORD`; remote ARTEX origins must use HTTPS. `WRAITH_MCP_ENABLED` is the global switch for MCP adapters, while commands, arguments, and tool allowlists remain in root-managed YAML. See [ARTEX handoff](artex.md) and [MCP offensive-tool bridge](mcp.md). Production configuration rejects an absent database secret at connection time. For passwords containing `@`, `:`, `/`, `?`, `#`, or brackets, construct URLs through SQLAlchemy or use the interactive installer.

Target scope is provided with each target: allowed hosts, excluded hosts, include paths, and exclude paths. Subdomains are not implicitly in scope. A discovered third-party URL remains out of scope unless the operator explicitly includes it.

API callers may generate reports in `report_output_directory` or one of its child directories, but cannot request a write elsewhere on the host.
