# MCP offensive-tool bridge

Wraith can communicate with a local stdio Model Context Protocol adapter. The first documented provider is [HexStrike AI](https://github.com/0x4m4/hexstrike-ai), whose MCP adapter launches as a local stdio process and forwards requests to its separately running HTTP server.

This integration is deliberately not automatic campaign fan-out. MCP servers may expose command execution, exploitation, file mutation, package installation, or destructive tools. Wraith therefore applies four gates:

1. MCP is globally disabled by default.
2. Each server and each tool is separately allowlisted in root-managed YAML.
3. Wraith derives the target from one completed or partial assessment; CLI callers cannot supply arbitrary tool arguments.
4. Every call requires `--confirm-authorized` and is recorded in `mcp_invocations` with a bounded, redacted result.

## HexStrike deployment

Install HexStrike separately in a dedicated security VM or isolated service account by following its upstream instructions. Start its HTTP backend and confirm its health before configuring Wraith:

```bash
cd /opt/hexstrike
/opt/hexstrike/.venv/bin/python hexstrike_server.py --port 8888
curl --fail http://127.0.0.1:8888/health
```

Keep the backend and adapter on loopback when they share the Wraith host. If the HexStrike backend is remote, protect that network path with isolation and authentication appropriate to the deployment; do not expose port 8888 directly to an untrusted network.

Edit `/etc/wraith-crawler/config.yaml` as root. The command must be an absolute executable path. The example uses HexStrike's documented `target` parameter for `nuclei_scan`:

```yaml
mcp:
  enabled: false
  servers:
    hexstrike:
      enabled: true
      command: /opt/hexstrike/.venv/bin/python
      args:
        - /opt/hexstrike/hexstrike_mcp.py
        - --server
        - http://127.0.0.1:8888
      timeout_seconds: 900
      max_response_bytes: 1048576
      tools:
        nuclei_scan:
          target_argument: target
          target_format: url
```

Then add the global switch to `/etc/wraith-crawler/runtime.env`:

```bash
WRAITH_MCP_ENABLED=true
```

Keep that file owned by `root:wraith-crawler` with mode `0640`. Repair and database reconfiguration preserve `WRAITH_MCP_*` values.

## Verification and invocation

```bash
sudo wraith-crawler mcp check --server hexstrike
sudo wraith-crawler mcp tools hexstrike
sudo wraith-crawler mcp run ASSESSMENT_ID hexstrike nuclei_scan \
  --confirm-authorized
sudo wraith-crawler mcp history --assessment-id ASSESSMENT_ID
```

`mcp check` performs the MCP initialize handshake and compares the advertised tools with Wraith's allowlist. `mcp run` launches a fresh adapter process, verifies the tool schema still contains the configured target argument, invokes it, terminates the adapter, and stores the audit result. MCP server requests back into Wraith—such as sampling or other callbacks—are rejected.

`target_format` can be `url`, `origin`, or `hostname`. `fixed_arguments` may supply a small root-reviewed JSON mapping, but it cannot override the generated target argument. Do not allowlist generic command execution, file mutation, payload generation, package installation, denial-of-service, persistence, credential attacks, or tools whose scope cannot be reduced to the exact assessment target.

MCP results are invocation evidence, not automatically confirmed Wraith findings. Review them in the provider and Wraith history before deciding whether a deterministic parser and evidence contract should promote a particular result type into the canonical findings model.
