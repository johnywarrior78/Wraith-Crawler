# Troubleshooting

Run `sudo wraith-crawler doctor` first. It distinguishes database, migration, reporting-view, Metabase, binary identity, optional-tool, and version failures.

## Installation stops before Metabase is created

The following symptoms together mean that installation stopped before the Metabase setup stage:

- doctor reports `FAILED metabase ConnectError: [Errno 111] Connection refused`;
- `docker logs wraith-metabase` reports `No such container`; and
- `/etc/wraith-crawler/metabase.env` does not exist.

In this situation, Docker and Metabase logs cannot identify the original failure because the container has not been created. Review the first installer error instead. One known cause is loss of DNS or Internet access while pip installs the application. Output such as the following is a network-resolution failure, not an unavailable Python package:

```text
NameResolutionError: Failed to resolve 'pypi.org'
Temporary failure in name resolution
ERROR: No matching distribution found for hatchling>=1.25
```

Check routing, DNS, and PyPI access before rerunning the installer:

```bash
ip route
cat /etc/resolv.conf
getent hosts pypi.org
getent hosts github.com
getent hosts registry-1.docker.io
curl -I --connect-timeout 15 https://pypi.org/simple/hatchling/
```

On systems managed by NetworkManager, inspect the active connection and supplied resolvers with:

```bash
nmcli -t -f NAME,DEVICE connection show --active
nmcli device show | grep -E 'GENERAL.DEVICE|IP4.DNS|IP6.DNS'
```

Restore the appropriate DNS service for the environment, then confirm that both `getent hosts pypi.org` and the PyPI `curl` request succeed. Public resolvers may be suitable for a standalone lab, while managed networks may require their internal DNS or HTTPS proxy.

Rerun the installer while preserving its output:

```bash
sudo ./install.sh 2>&1 | tee wraith-install.log
```

If the existing-installation menu appears while `metabase.env` is still absent, choose **Reconfigure Database**. Do not choose **Repair** in this state: Repair deliberately requires the existing Metabase secret file and cannot reconstruct credentials that were never created. Reconfiguration preserves existing roles, databases, and application users while completing the interrupted setup with the database credentials supplied at the prompts.

After installation completes, verify the expected artifacts and health endpoint:

```bash
sudo test -f /etc/wraith-crawler/metabase.env && echo 'Metabase environment exists'
sudo docker ps -a --filter name=wraith-metabase
curl -fsS http://127.0.0.1:3000/api/health
sudo wraith-crawler doctor
```

The health response should be `{"status":"ok"}`. Never publish `/etc/wraith-crawler/runtime.env`, `/etc/wraith-crawler/metabase.env`, database passwords, or `bash -x` installer output; they can contain credentials. A normal installer log masks interactive password entry and is the appropriate diagnostic artifact.

## Common installation and runtime cases

- a large target file causes the CLI or API process to consume memory for hours: rerun it with `--enqueue`, preferably using `--profile discovery_only` for the first pass. Check `wraith-crawler campaign status CAMPAIGN_ID` and the `wraith-crawler-worker@*` services. Do not compensate by raising inline `target_concurrency`.
- campaign jobs remain queued: confirm at least one worker is active with `systemctl status wraith-crawler-worker@1`, then inspect `journalctl -u 'wraith-crawler-worker@*'`. Run migrations if logs report missing `scan_campaigns` or `scan_jobs` tables.
- one campaign must stop without pausing all workers: run `wraith-crawler campaign stop CAMPAIGN_ID`. Its queued jobs become cancelled immediately; already running targets finish, and other campaigns continue normally.
- a worker repeatedly restarts or systemd reports an OOM stop: inspect the failed job and scanner logs, keep `queue.worker_plugin_concurrency` low, and size the worker override before increasing `MemoryMax`. Expired jobs are reclaimed automatically; exhausted jobs require `wraith-crawler campaign retry CAMPAIGN_ID` after the cause is fixed.
- worker scaling is refused: run `sudo wraith-crawler-workers plan --requested N --json` and inspect the binding CPU, available-memory, or database constraint. Resize or tune the host before using `--force`.
- the configured worker count does not match active services: run `sudo wraith-crawler-workers set N`, then `sudo wraith-crawler-workers status`. Upgrade and Repair also reconcile and disable extra instances.
- `sudo wraith-crawler-workers` reports command not found: check `sudo /usr/local/sbin/wraith-crawler-workers status`. If the absolute path is also absent, pull the latest release and run Upgrade or Repair; version 0.8.1 publishes verified links in both `/usr/local/bin` and `/usr/bin` so restricted sudo paths can resolve the command.
- `artex check` reports connection refused: ARTEX is a separate service and Wraith does not install it. Confirm ARTEX answers on the configured origin (default `http://127.0.0.1:8787`) and that `WRAITH_ARTEX_URL` matches its bind address.
- ARTEX is disabled or its password is missing: add `WRAITH_ARTEX_ENABLED=true` and `WRAITH_ARTEX_PASSWORD=...` to `/etc/wraith-crawler/runtime.env`, keep the file mode `0640 root:wraith-crawler`, then rerun `sudo wraith-crawler artex check`. Never pass the password on the command line.
- an ARTEX task exists but scope approval failed: the external task ID is preserved in `wraith-crawler artex list`. Correct the ARTEX configuration and review that task in ARTEX; Wraith will not silently create a duplicate.
- `mcp check` reports an adapter exit or connection refusal: verify the absolute `command` and adapter path in `/etc/wraith-crawler/config.yaml`, run the provider's health check, and confirm the adapter can reach its backend. For HexStrike, check `curl --fail http://127.0.0.1:8888/health` from the Wraith host.
- MCP is disabled or a tool is not allowlisted: set `WRAITH_MCP_ENABLED=true`, enable that server in YAML, and add only the exact root-reviewed tool contract. Wraith intentionally has no CLI option to bypass the allowlist or inject arbitrary arguments.

- “wraith-crawler: command not found”: first check the spelling (`wraith`, not `wriath`). Rerun the current `sudo ./install.sh` and choose **Repair**. It installs the managed launcher at `/usr/local/bin/wraith-crawler` and a `/usr/bin/wraith-crawler` command link for Kali environments whose `sudo` PATH omits `/usr/local/bin`. Confirm with `command -v wraith-crawler`; use `sudo wraith-crawler --help` because runtime credentials are deliberately protected.
- “No module named pip” under `/opt/wraith-crawler/.venv`: that path came from an older interrupted installer. The current installer uses system Python directly. Confirm `python3.12 -m pip --version`, then rerun `sudo WRAITH_PYTHON_EXECUTABLE="$(command -v python3.12)" ./install.sh`. The stale `.venv` is ignored.
- “uninstall-no-record-file” for Starlette or another Kali/Debian module: the checkout predates the private runtime installer. Current installation uses the selected system interpreter with `pip --target /opt/wraith-crawler/.python-runtime`; it never uninstalls or replaces distribution-owned packages.
- `AttributeError: module 'psycopg_c._psycopg' has no attribute 'ready_c'`, or pip builds Wraith 0.7.0 but reports installing an older Wraith version: global Python package files have been mixed across versions. Pull the current repository and rerun **Upgrade**. It builds and validates a clean private runtime before migrations, so the incompatible global `psycopg_c` is no longer imported. Do not try to repair this by uninstalling Kali's global Python packages.
- Installer exits during pip and `/usr/local/bin/wraith-crawler` starts with Python instead of `#!/usr/bin/env bash`: the source tree predates the guarded pip installation. Current installers restore the managed launcher even when pip fails. Transfer the complete current source tree, verify that `install.sh` contains `pip_status=$?`, and rerun while capturing the full output.

- target file returns `PermissionError: [Errno 13]`: the managed launcher runs as `wraith-crawler`. Grant that group read access with `sudo chgrp wraith-crawler /absolute/path/to/targets.txt` and `sudo chmod 0640 /absolute/path/to/targets.txt`; every parent directory must also allow traversal by that account.
- “wrong httpx binary”: Python HTTPX and ProjectDiscovery HTTPX share a command name. Current installations isolate the scanner at `/usr/local/lib/wraith-crawler/bin/httpx` and configure that absolute path. Rerun the current installer; it builds the scanner in a temporary directory, validates its identity, and installs it without touching Python's `/usr/local/bin/httpx` command.
- Katana or Nuclei reports `permission denied` below `/root/.config`: an older launcher preserved root's home while dropping privileges. Current launchers use `/var/lib/wraith-crawler` for `HOME` and XDG state, create the directories with service-account ownership, and update Nuclei templates as that account. Rerun **Repair**.
- Doctor says the private HTTPX binary is wrong even though `httpx -version` reports `Current Version`: an older identity parser expected the literal word `projectdiscovery`. Current validation recognizes ProjectDiscovery's documented version output while continuing to reject Python HTTPX.
- “group wraith-crawler exists”: this is residue from an interrupted installation. Current `install.sh` reuses the existing system group, creates the missing service user with that group, and can be rerun safely. The PostgreSQL role created before the interruption is preserved and validated with the password you supply.
- database connection failure: test the exact host/port/name/user/password with `psql`; do not URL-interpolate special characters.
- `permission denied for schema public` while Alembic creates `alembic_version`: the selected role can connect but lacks migration DDL privileges. Current installers grant `CREATE` on a selected local database and `USAGE, CREATE` on its `public` schema without changing ownership. For a remote PostgreSQL server, its administrator must grant those privileges before installation.
- Metabase repeatedly resets connections and never becomes healthy: a container using bridge networking cannot reach host PostgreSQL at `127.0.0.1`. Current Linux deployments use host networking with Metabase Jetty bound to `127.0.0.1`, so both the application database and reporting database remain local-only. On failure, the installer prints the last 120 container log lines.
- reporting views missing: run `alembic upgrade head` as the application role, then rerun doctor.
- optional scanner disabled: install its official binary or correct the configured path; other plugins will continue.
- `ssrf_validation` is `not_applicable`: configure both public HTTPS callback templates in the protected runtime environment. Confirm that the poll API returns the exact callback token only after observing the callback path.
- `idor_validation` is `not_applicable`: configure two distinct dedicated test sessions and two distinct owned object IDs. The validator intentionally refuses anonymous-only or single-session inference.
- active-safe plugin is `not_applicable`: confirm the scan uses `--profile active_safe`. XXE, traversal, and JWT also require their protected proof fixtures from [the active-safe guide](active-safe.md); SSTI and CRLF require discovered same-origin GET query parameters.
- Katana timeout: inspect the Katana plugin execution. Seed HTTP, TLS, headers, Nuclei, and Nikto remain independent.
- Metabase unhealthy: inspect `docker compose ... logs metabase`, its metadata database, and `/api/health`.
- suspected finding: use the manual-review queue and preserve the documented evidence boundary.
- rate limit/WAF: lower request rate and concurrency; do not evade access controls.

Logs are JSON on console and rotated files when configured. They include assessment, target, plugin, event, and severity but redact secret-bearing fields.
