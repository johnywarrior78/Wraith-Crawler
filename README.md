# Wraith Crawler

Wraith Crawler is an evidence-first external web application security assessment platform. It discovers an authorized target's reachable attack surface, runs bounded non-destructive checks, normalizes findings, records assessment history in PostgreSQL, and produces API, PDF, Excel, and Metabase outputs.

It is designed for repeatable assessment workflows where scope, evidence, scanner health, and reporting matter as much as detection. 

> [!CAUTION]
> Only scan systems you own or have explicit permission to test. Wraith Crawler does not authorize testing and is not designed for denial of service, brute force, credential reuse, destructive payloads, database dumping, persistence, lateral movement, or unrestricted internal SSRF probing.

## Highlights

- Strict HTTP(S) scope enforcement and bounded concurrency, rate, depth, and timeout controls.
- Phase-driven workflow: Reconnaissance → Scanning → Enumeration → Safe Validation → Analysis → Attack Path → Post-Exploitation Reasoning.
- Built-in checks for HTTP behavior, TLS, headers, session cookies, CORS, forms, JavaScript, APIs, management/debug/health surfaces, directory listings, CMS/technology fingerprints, exposed files, and manual-review candidates, plus bounded SQL-error/boolean and inert HTML-injection confirmation.
- Integrated ProjectDiscovery HTTPX, Katana, Nuclei, Dalfox, SQLMap, Nikto, and Retire.js adapters.
- Optional automatic SSRF proof through an operator-controlled public callback and read-only IDOR/BOLA proof with two dedicated test identities.
- Explicit `active_safe` profile for arithmetic-only SSTI, inert CRLF, public-callback XXE, operator-canary traversal, and unsigned-JWT confirmation.
- Evidence-backed finding lifecycle, scan-specific OWASP coverage, MITRE ATT&CK mappings, attacker narratives, attack paths, priorities, and scan history.
- PostgreSQL persistence with Alembic migrations and stable read-only reporting views.
- PDF and Excel reports, REST API, and nine provisioned Metabase dashboards.
- Optional local LLM enrichment that cannot replace deterministic evidence or alter authoritative security facts.
- Optional, explicit handoff of a completed assessment to a separately deployed ARTEX task, with exact-host scope, target gates, and no stored ARTEX credential.
- Resource-aware systemd worker scaling and an opt-in, allowlisted stdio MCP bridge for selected assessments.

## Supported production systems

The production installer supports current Debian, Ubuntu, and Kali Linux systems with Python 3.12 or newer. It uses the selected system interpreter but installs Wraith's Python packages into a fresh private runtime under `/opt/wraith-crawler/.python-runtime`; it does not create a production virtual environment or modify the distribution's Python packages.

The installer provisions:

- Wraith Crawler under `/opt/wraith-crawler`;
- a protected `wraith-crawler` service account and runtime configuration;
- the `wraith-crawler` command in `/usr/bin` and `/usr/local/bin`;
- PostgreSQL roles, database migrations, and reporting views;
- external security tools and service-owned scanner state;
- the loopback-only API service and Metabase deployment;
- a durable PostgreSQL campaign queue with bounded, restartable workers.

## Installation

Clone the repository on the target Linux system, then run:

```bash
chmod +x install.sh
sudo ./install.sh
```

The installer prompts separately for PostgreSQL and application-administrator credentials. It can be safely rerun and provides **Upgrade**, **Repair**, and **Reconfigure Database** workflows for an existing installation.

Verify the completed installation:

```bash
command -v wraith-crawler
sudo wraith-crawler --help
sudo wraith-crawler doctor
```

See the full [installation guide](docs/installation.md), [configuration reference](docs/configuration.md), and [troubleshooting guide](docs/troubleshooting.md).

## CLI usage

Run a standard assessment against an explicitly authorized target:

```bash
sudo wraith-crawler --url https://authorized.example --profile standard
sudo wraith-crawler --url https://authorized.example --profile active_safe --verbose
```

The standard and deep profiles actively validate discovered query candidates. Confirmed SQL injection checks use only database-error or stable true/false response oracles; they do not enumerate or dump data. HTML injection is confirmed with a non-executable custom element, while Dalfox remains responsible for asserting executable XSS.

Additional examples:

```bash
# Scan several authorized targets from an absolute-path input file.
sudo wraith-crawler --file /absolute/path/to/targets.txt --profile standard

# Queue a large discovery campaign without retaining every target in memory.
sudo wraith-crawler --file /absolute/path/to/targets.txt \
  --profile discovery_only --enqueue --campaign-name "Authorized inventory"

# Inspect campaign progress and individual jobs.
sudo wraith-crawler campaign list
sudo wraith-crawler campaign status CAMPAIGN_ID
sudo wraith-crawler campaign jobs CAMPAIGN_ID --limit 100
sudo wraith-crawler campaign stop CAMPAIGN_ID

# Size and apply a larger worker pool for a 7,000-host bare-target inventory.
sudo wraith-crawler-workers plan --targets 7000 --schemeless --requested 8
sudo wraith-crawler-workers set 8

# After reviewing one completed assessment, explicitly promote it to ARTEX.
sudo wraith-crawler artex check
sudo wraith-crawler artex promote ASSESSMENT_ID
sudo wraith-crawler artex status ASSESSMENT_ID

# Check an enabled MCP adapter and explicitly invoke one allowlisted tool.
sudo wraith-crawler mcp check --server hexstrike
sudo wraith-crawler mcp run ASSESSMENT_ID hexstrike nuclei_scan \
  --confirm-authorized

# Select or exclude individual plugins.
sudo wraith-crawler --url https://authorized.example \
  --plugin seed_http --plugin tls
sudo wraith-crawler --url https://authorized.example --exclude-plugin katana

# Run the focused session-cookie, CMS, and directory-listing workflow.
sudo wraith-crawler --url https://authorized.example \
  --plugin seed_http --plugin html_discovery --plugin cookie_security \
  --plugin cms_detection --plugin directory_listing

# Inspect coverage and installation health.
sudo wraith-crawler coverage
sudo wraith-crawler doctor --json

# Generate both report formats from a completed assessment.
sudo wraith-crawler report ASSESSMENT_ID --format both --output output
```

Target files accept one target per line. Explicit `http://` or `https://` URLs scan only that scheme; bare `host[:port][/path]` entries expand to HTTPS and HTTP targets, in that order. Blank lines and comments are ignored, and targets are canonicalized and deduplicated. Use an absolute file path readable by the service account.

Use `--enqueue` for large inventories. Targets are streamed into PostgreSQL in bounded chunks and processed by independent systemd workers, so the CLI and API do not hold the campaign in memory. New installations start four workers. `wraith-crawler-workers plan` measures the host and `set` reconciles the instance count; existing installations keep their configured count until the operator changes it. See [large-campaign scaling](docs/scaling.md).

ARTEX is not the large-inventory scheduler and is not bundled into Wraith. Wraith workers perform bounded reconnaissance and assessment at scale; an operator may then promote selected completed or partial assessments to a separately installed ARTEX instance. Every promoted task is exact-host scoped, created with ARTEX's target gate enabled, and excludes destructive or denial-of-service objectives. See [ARTEX handoff](docs/artex.md).

MCP is also a selected-assessment integration, not a second bulk queue. Wraith speaks bounded stdio MCP to a locally configured adapter, derives the target from an existing assessment, denies every tool not explicitly allowlisted, requires an authorization confirmation per invocation, and records the result as invocation evidence. See [MCP offensive-tool bridge](docs/mcp.md).

Read the complete [CLI reference](docs/cli.md), [plugin contracts](docs/plugins.md), [automatic SSRF/IDOR validation guide](docs/active-validation.md), and [security model](docs/security-model.md) before operating the scanner.

## Services and outputs

Default production endpoints bind only to loopback:

| Service | Address | Purpose |
| --- | --- | --- |
| Wraith Crawler API | `http://127.0.0.1:8080` | Authenticated application and assessment API |
| Metabase | `http://127.0.0.1:3000` | Provisioned reporting dashboards |
| ARTEX (optional, separate install) | `http://127.0.0.1:8787` | Human-gated validation of selected Wraith assessments |
| HexStrike server (optional, separate install) | `http://127.0.0.1:8888` | Backend reached through its local MCP adapter |

Place a maintained reverse proxy with TLS and appropriate access controls in front of either endpoint before remote exposure.

Reports are generated from persisted canonical data rather than raw scanner output. See [reporting](docs/reporting.md), [dashboard metrics](docs/dashboard-metrics.md), and [reporting views](docs/reporting-views.md).

## Development

Development and tests may use a virtual environment:

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
ruff check src tests migrations scripts
pytest
```

PostgreSQL is required for production behavior and reporting-view integration. SQLite is limited to development tests.

Before submitting changes, read [CONTRIBUTING.md](CONTRIBUTING.md) and the [development guide](docs/development.md).

## Documentation

- [Automatic SSRF and IDOR validation](docs/active-validation.md)
- [Active-safe validation profile](docs/active-safe.md)
- [Architecture](docs/architecture.md)
- [Large-campaign scaling](docs/scaling.md)
- [MCP offensive-tool bridge](docs/mcp.md)
- [Attack paths](docs/attack-paths.md)
- [Backup and restore](docs/backup-restore.md)
- [Database model](docs/database.md)
- [Metabase](docs/metabase.md)
- [MITRE ATT&CK mapping](docs/mitre-attack.md)
- [OWASP coverage](docs/owasp-coverage.md)
- [Testing](docs/testing.md)
- [Security policy](SECURITY.md)

## License

Licensed under the Apache License 2.0. See [LICENSE](LICENSE).

