# Automatic SSRF and IDOR Validation

Wraith can automatically promote SSRF and IDOR/BOLA candidates to confirmed findings when the operator supplies the proof infrastructure that those vulnerability classes require. The validators are enabled in the `standard` and `deep` profiles, but report `not_applicable` until their protected settings are present.

## Protected runtime configuration

Put these values in `/etc/wraith-crawler/runtime.env`, which is read by the managed CLI launcher and systemd services. Do not pass sessions or callback API credentials as command-line arguments and do not commit them to YAML or Git.

```bash
sudoedit /etc/wraith-crawler/runtime.env
```

SSRF settings:

```bash
WRAITH_SSRF_CALLBACK_URL='https://oast.operator.example/callback/{token}'
WRAITH_SSRF_POLL_URL='https://oast.operator.example/api/events/{token}'
WRAITH_SSRF_POLL_AUTHORIZATION='Bearer replace-with-callback-api-credential'
```

Both URL templates must be credential-free HTTPS URLs with exactly one `{token}` placeholder. Their hosts must resolve exclusively to public addresses. The callback receiver records inbound target requests. The poll endpoint must return the following only after it has recorded the corresponding callback:

```json
{"observed": true, "token": "the-exact-token-from-the-poll-path"}
```

The callback and poll paths must be separate so polling cannot create its own callback event. Wraith never requests the callback URL itself, follows no target or poll redirects, and never supplies loopback, private, link-local, multicast, reserved, or cloud-metadata destinations.

IDOR/BOLA settings accept either an `Authorization` value or a `Cookie` value for each identity:

```bash
WRAITH_IDOR_IDENTITY_A_COOKIE='session=first-dedicated-test-session'
WRAITH_IDOR_IDENTITY_B_COOKIE='session=second-dedicated-test-session'
WRAITH_IDOR_IDENTITY_A_OBJECT_ID='object-owned-by-identity-a'
WRAITH_IDOR_IDENTITY_B_OBJECT_ID='object-owned-by-identity-b'
```

Bearer-token alternative:

```bash
WRAITH_IDOR_IDENTITY_A_AUTHORIZATION='Bearer first-dedicated-test-token'
WRAITH_IDOR_IDENTITY_B_AUTHORIZATION='Bearer second-dedicated-test-token'
```

Use dedicated, least-privileged test accounts and synthetic objects. The two credentials and two object IDs must be distinct. A configured object pair should represent the object class used by the target URL; for heterogeneous object types, run separate targeted assessments with the corresponding pair.

After editing the file, preserve its permissions. Restart the API only if assessments are launched through the API; each CLI invocation reloads the file automatically.

```bash
sudo chown root:wraith-crawler /etc/wraith-crawler/runtime.env
sudo chmod 0640 /etc/wraith-crawler/runtime.env
sudo systemctl restart wraith-crawler-api
```

## Confirmation requirements

SSRF is confirmed only when the poll service reports the exact unpredictable token sent to one candidate parameter. A reflected callback URL, target redirect, timeout, or generic poll response is insufficient.

IDOR/BOLA uses read-only `GET` requests on the seed origin only. For an operator-declared owned object, it requires all of the following:

1. The owner receives a successful, non-error object response.
2. The other identity receives an equivalent response for that owned object.
3. The other identity's own declared object produces a distinct valid response.
4. An anonymous control is denied or materially different.
5. A synthetic nonexistent-object control is denied or materially different.

Redirects are not followed. Authentication material, object IDs, callback tokens, and response bodies are never persisted; evidence contains labels, status codes, similarity measurements, and SHA-256 fingerprints only.

Run the normal authorized assessment after configuration:

```bash
sudo wraith-crawler --url https://authorized.example --profile standard --verbose
```

Review `ssrf_validation` and `idor_validation` in the plugin execution summary. A candidate that does not meet every confirmation condition remains a manual-review finding rather than being promoted.
