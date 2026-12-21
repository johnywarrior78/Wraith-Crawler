# CLI

```bash
sudo wraith-crawler -u https://authorized.example
sudo wraith-crawler --url https://authorized.example:8443/app
sudo wraith-crawler --file /absolute/path/to/targets.txt --profile standard
sudo wraith-crawler --file /absolute/path/to/targets.txt \
  --profile discovery_only --enqueue --campaign-name "Authorized inventory"
sudo wraith-crawler --file /absolute/path/to/targets.txt --plugin seed_http --plugin tls
sudo wraith-crawler --url https://authorized.example \
  --plugin seed_http --plugin html_discovery --plugin cookie_security \
  --plugin cms_detection --plugin directory_listing
sudo wraith-crawler --url https://authorized.example --exclude-plugin katana
sudo wraith-crawler --url https://authorized.example --profile active_safe --verbose
sudo wraith-crawler doctor
sudo wraith-crawler coverage
sudo wraith-crawler report ASSESSMENT_ID --format both --output output
sudo wraith-crawler campaign list
sudo wraith-crawler campaign status CAMPAIGN_ID
sudo wraith-crawler campaign jobs CAMPAIGN_ID --limit 100
sudo wraith-crawler campaign retry CAMPAIGN_ID
sudo wraith-crawler campaign stop CAMPAIGN_ID
sudo wraith-crawler workers plan --targets 7000 --schemeless --requested 8
sudo wraith-crawler artex check
sudo wraith-crawler artex promote ASSESSMENT_ID
sudo wraith-crawler artex status ASSESSMENT_ID
sudo wraith-crawler mcp check --server hexstrike
```

These examples use the installed `/usr/local/bin/wraith-crawler` launcher. In an editable development virtualenv, invoke `wraith-crawler` directly without `sudo`.
Use an absolute path for target files; the service account must be able to read the file. The managed launcher runs scans as `wraith-crawler`, so a private target file can be shared without making it world-readable:

```bash
sudo chgrp wraith-crawler /absolute/path/to/targets.txt
sudo chmod 0640 /absolute/path/to/targets.txt
```

Target files ignore blank lines and lines beginning with `#`, canonicalize URLs, and deduplicate them. An explicit `http://` or `https://` URL scans only that URL. A bare `host[:port][/path]` entry is expanded into HTTPS and HTTP targets, in that order. For example, `ac5603.customervoice360.com:443` scans both `https://ac5603.customervoice360.com/` and `http://ac5603.customervoice360.com:443/`. Explicit unsupported schemes remain invalid. A bare inventory can therefore create up to two jobs per line.

## Large campaigns

Use `--enqueue` instead of an inline batch for large inventories. The file is streamed, deduplicated, and inserted into PostgreSQL in configured chunks. The command returns a campaign ID as soon as ingestion completes; independent workers claim one target at a time with renewable leases.

```bash
sudo wraith-crawler --file /absolute/path/to/targets.txt \
  --profile discovery_only --enqueue --campaign-name "Quarterly perimeter"

sudo wraith-crawler campaign status CAMPAIGN_ID
sudo wraith-crawler campaign jobs CAMPAIGN_ID --limit 100 --offset 0
```

Failed jobs retry automatically with bounded backoff. After correcting a persistent failure, requeue only exhausted jobs with `campaign retry`. Worker death does not lose the campaign: an expired lease marks the interrupted assessment failed and makes the target available to another worker, up to the configured attempt limit.

Stop one campaign without affecting any other campaign or disabling the worker pool:

```bash
sudo wraith-crawler campaign stop CAMPAIGN_ID
```

The command immediately changes the campaign to `cancelled`, prevents new claims, and changes all unclaimed jobs to `cancelled`. Jobs already owned by workers are allowed to finish so their scanners and persisted evidence are not cut off mid-write. If an owned job fails or its lease expires after the stop, it becomes cancelled rather than being requeued. Repeating the command is safe; stopped campaigns cannot use `campaign retry`.

The production installer starts four workers by default. Inspect them with:

```bash
sudo wraith-crawler-workers status
sudo journalctl -u 'wraith-crawler-worker@*' --since today
```

Plan and apply a count only after checking assessment authorization and the target-side rate limit:

```bash
sudo wraith-crawler-workers plan --targets 7000 --schemeless --requested 8
sudo wraith-crawler-workers set 8
```

Each worker processes one target at a time and uses the lower `queue.worker_plugin_concurrency` limit. The systemd template also applies CPU, memory, and process ceilings so a scanner failure is contained to its worker.

The planner exits nonzero when the requested count exceeds its conservative CPU, available-memory, or database-worker limit. `set` honors that result. `--force` exists for a host that has been independently load-tested; it does not change the cgroup limits or the target's authorization.

Inline execution is refused when expanded input exceeds `queue.inline_target_limit` (100 by default). This prevents accidental use of the legacy in-process batch path for an inventory that belongs in the durable queue.

`--plugin` may be repeated to select capabilities. `--exclude-plugin` may be repeated. `--profile`, `--llm`, `--llm-model`, `--environment`, `--output`, and `--verbose` control the assessment. `WRAITH_DATABASE_URL` is preferred over `--database-url` because command arguments may be visible to other local users.

`--profile active_safe` inherits the deep assessment and enables five evidence-gated active validators. It must be selected explicitly and some validators require protected proof fixtures; see [Active-Safe Validation Profile](active-safe.md).

Automatic `ssrf_validation` and `idor_validation` are included in standard/deep assessments but become applicable only when their protected callback or test-identity settings are present. Configure them through `/etc/wraith-crawler/runtime.env`, never CLI arguments; see [Automatic SSRF and IDOR Validation](active-validation.md).

Every successful inline target prints its persisted assessment ID. A fully failed inline batch exits nonzero; partial batch success still exposes failed targets in output. Enqueued campaigns expose assessment IDs through `campaign jobs` as work completes.

## ARTEX handoff

ARTEX promotion is deliberately per assessment and explicit. Configure the separate service, review the Wraith evidence, then run `artex promote`. Repeating promotion is idempotent and returns the existing mapping rather than creating a second task. `artex status` synchronizes the ARTEX task state and returns a bounded finding summary without copying raw ARTEX evidence into Wraith.

```bash
sudo wraith-crawler artex check
sudo wraith-crawler artex promote ASSESSMENT_ID \
  --objective "Validate the confirmed authentication and injection findings"
sudo wraith-crawler artex status ASSESSMENT_ID
sudo wraith-crawler artex list
```

The generated ARTEX task permits only the assessment's exact hostname, enables the target approval gate, disables seed-first execution, and states non-destructive constraints. ARTEX remains a separate service; see [ARTEX handoff](artex.md).

## MCP tools

MCP calls are explicit and per assessment. `mcp check` verifies that configured allowlisted tools are actually advertised. `mcp run` requires a completed or partial assessment and `--confirm-authorized`; Wraith generates the tool's target argument from that assessment and accepts no arbitrary command-line arguments.

```bash
sudo wraith-crawler mcp check --server hexstrike
sudo wraith-crawler mcp tools hexstrike
sudo wraith-crawler mcp run ASSESSMENT_ID hexstrike nuclei_scan \
  --confirm-authorized
sudo wraith-crawler mcp history --assessment-id ASSESSMENT_ID
```

See [MCP offensive-tool bridge](mcp.md) for deployment and allowlist configuration.

The focused detection workflow includes its declared prerequisites: `seed_http` captures the initial response, `html_discovery` supplies evidence-derived in-scope paths, `cookie_security` inventories likely authentication/session cookies without retaining their values, `cms_detection` applies passive multi-signal fingerprints, and `directory_listing` performs bounded GET checks against at most 10 discovered directory candidates.
