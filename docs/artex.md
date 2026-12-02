# ARTEX handoff

Wraith Crawler and ARTEX have separate responsibilities:

- Wraith streams large authorized inventories into a durable queue and runs bounded, deterministic reconnaissance and validation workers.
- ARTEX is an independently deployed system for deeper agent-assisted validation of a small number of operator-selected assessments.

ARTEX is not vendored, installed, or started by Wraith. This avoids coupling Wraith's Apache-2.0 codebase and predictable worker controls to a separate project with its own deployment, license, model, sandbox, and approval configuration.

## Configure

Install and initialize the maintained ARTEX service separately, following its own documentation. Keep a local deployment bound to loopback. For a remote deployment, Wraith requires HTTPS so the password and session token are never sent in clear text.

Add the integration secret to Wraith's protected environment:

```bash
sudoedit /etc/wraith-crawler/runtime.env
```

```text
WRAITH_ARTEX_ENABLED=true
WRAITH_ARTEX_URL=http://127.0.0.1:8787
WRAITH_ARTEX_USERNAME=ARTEX
WRAITH_ARTEX_PASSWORD=replace-with-the-initialized-ARTEX-password
```

Preserve `0640 root:wraith-crawler` permissions and verify without exposing the password:

```bash
sudo chown root:wraith-crawler /etc/wraith-crawler/runtime.env
sudo chmod 0640 /etc/wraith-crawler/runtime.env
sudo wraith-crawler artex check
```

## Promote and monitor

Use the assessment ID printed by an inline scan or shown in `campaign jobs`:

```bash
sudo wraith-crawler artex promote ASSESSMENT_ID
sudo wraith-crawler artex status ASSESSMENT_ID
sudo wraith-crawler artex list
```

Promotion accepts only a completed or partial assessment and is idempotent. Wraith sends a bounded summary of up to 25 non-false-positive findings. It creates the task with:

- an exact-domain or exact-IP allow rule;
- operator-approved scope for that exact host;
- ARTEX's target gate enabled;
- seed-first execution disabled;
- a finite task timeout;
- explicit prohibitions on denial of service, persistence, destructive writes, social engineering, and unrelated-data access.

The target gate still requires the operator to review ARTEX decisions. A Wraith promotion is not blanket approval for every proposed action.

`artex status` fetches the task state and a bounded finding summary. Raw ARTEX evidence is intentionally left in ARTEX. Wraith persists the external task ID, status, finding count, timestamps, objective, and errors; it never stores the ARTEX password or bearer token.

## API

Authenticated Wraith analysts or administrators can use:

- `POST /api/v1/assessments/{assessment_id}/artex` with `{"objective": "optional operator objective"}`;
- `POST /api/v1/assessments/{assessment_id}/artex/sync`;
- `GET /api/v1/artex/tasks`.

Use Wraith's campaign queue—not ARTEX promotion—for a 10,000-URL inventory. Start with `discovery_only`, inspect the results, then promote only the assessments that justify deeper validation.
