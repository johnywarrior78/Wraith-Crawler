# Active-Safe Validation Profile

The `active_safe` profile runs the normal deep assessment plus bounded validators that send controlled proof payloads. It is explicitly opt-in and intended only for targets where the operator is authorized to perform active validation.

```bash
sudo wraith-crawler --url https://authorized.example --profile active_safe --verbose
```

The profile never performs brute force, credential guessing, denial of service, arbitrary file retrieval, internal-network requests, data extraction, persistence, reverse shells, or destructive HTTP methods. It does not run request-smuggling, race-condition, resource-exhaustion, cache-poisoning, stored-XSS, or executable-upload payloads.

## Validators and boundaries

| Plugin | Proof required | Hard boundary |
| --- | --- | --- |
| `ssti_validation` | Two distinct template expressions produce their exact integer multiplication results | Same-origin GET; at most three query candidates; no object traversal, file/environment access, or commands |
| `crlf_validation` | One unique `X-Wraith-Probe` response header appears only after the CRLF probe | Same-origin GET; at most five candidates; cache busting and `no-store`; no cookies, redirects, or body injection |
| `xxe_validation` | The public poll API reports the exact token from one external XML entity | One operator-approved POST; public HTTPS entity only; no local file, internal address, expansion, or response extraction |
| `traversal_canary_validation` | A response contains the exact token from an operator-created Wraith fixture and both controls do not | Same-origin GET; at most three file/path candidates; no arbitrary or system file names |
| `jwt_validation` | A signed token succeeds, an invalid signature receives `401/403`, and the same claims with `alg: none` reproduce the valid response | Three GETs to an approved HTTPS read-only endpoint; dedicated account; no claim changes or key attacks |

Findings are confirmed only when every proof control succeeds. Otherwise the plugin completes without promoting a vulnerability. Payload values, credentials, JWTs, canary paths/tokens, callback URLs, XML bodies, and response bodies are not persisted.

## Public callback configuration

XXE uses the same public callback and exact-token polling contract as SSRF:

```bash
WRAITH_SSRF_CALLBACK_URL='https://oast.operator.example/callback/{token}'
WRAITH_SSRF_POLL_URL='https://oast.operator.example/api/events/{token}'
WRAITH_SSRF_POLL_AUTHORIZATION='Bearer replace-with-poll-api-credential'
```

The callback and poll endpoints must be separate, credential-free HTTPS URLs whose hosts resolve exclusively to public addresses. The poll response contract is documented in [Automatic SSRF and IDOR Validation](active-validation.md).

## XXE fixture

Use an HTTPS endpoint that is explicitly approved for one non-destructive XML POST. The operator is responsible for ensuring that this request cannot create, update, submit, purchase, message, or otherwise mutate application state.

```bash
WRAITH_XXE_ENDPOINT_URL='https://authorized.example/test/xml/validate'
WRAITH_XXE_BODY_TEMPLATE='<request><value>{wraith_entity}</value></request>'
WRAITH_XXE_AUTHORIZATION='Bearer dedicated-test-token'
```

`WRAITH_XXE_COOKIE` may be used instead of or alongside Authorization. The template must be a complete XML document with one `{wraith_entity}` text placeholder. It cannot contain a DTD, entity declaration, `SYSTEM`, or `PUBLIC` declaration; Wraith creates the single safe public entity itself.

## Traversal canary

Create a benign fixture specifically for the assessment outside the application’s intended file-serving root. Its content must be a unique value beginning with `wraith-canary-`. Configure the exact path value that should be supplied to the discovered file/path parameter:

```bash
WRAITH_TRAVERSAL_CANARY_PATH='../../assessment-fixtures/wraith-canary.txt'
WRAITH_TRAVERSAL_CANARY_TOKEN='wraith-canary-replace-with-a-unique-value'
```

The path must contain `wraith` and cannot reference common operating-system or credential paths. The token must not appear in the path, preventing reflected input from being mistaken for retrieved file content. Remove the fixture after testing.

## JWT fixture

Use a dedicated, least-privileged test account and an HTTPS endpoint that performs only a read, such as `/api/me`:

```bash
WRAITH_JWT_READ_ONLY_URL='https://authorized.example/api/me'
WRAITH_JWT_AUTHORIZATION='Bearer signed.dedicated.jwt'
```

Wraith preserves the original claims. It changes only the signature control and then the algorithm/signature for the unsigned-token probe. It does not inspect or persist claims, brute-force keys, alter identities or roles, or test key-confusion URLs.

## Protected runtime file

Store all values in `/etc/wraith-crawler/runtime.env`, not YAML or shell history:

```bash
sudoedit /etc/wraith-crawler/runtime.env
sudo chown root:wraith-crawler /etc/wraith-crawler/runtime.env
sudo chmod 0640 /etc/wraith-crawler/runtime.env
```

Restart the API only when assessments are launched through the service:

```bash
sudo systemctl restart wraith-crawler-api
```

Review the five plugin states in the execution summary. Missing proof configuration produces `not_applicable`; an out-of-scope or unsafe endpoint produces `blocked`.
