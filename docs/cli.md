# CLI

```bash
sudo wraith-crawler -u https://authorized.example
sudo wraith-crawler --url https://authorized.example:8443/app
sudo wraith-crawler --file /absolute/path/to/targets.txt --profile standard
sudo wraith-crawler --file /absolute/path/to/targets.txt --plugin seed_http --plugin tls
sudo wraith-crawler --url https://authorized.example \
  --plugin seed_http --plugin html_discovery --plugin cookie_security \
  --plugin cms_detection --plugin directory_listing
sudo wraith-crawler --url https://authorized.example --exclude-plugin katana
sudo wraith-crawler --url https://authorized.example --profile active_safe --verbose
sudo wraith-crawler doctor
sudo wraith-crawler coverage
sudo wraith-crawler report ASSESSMENT_ID --format both --output output
```

These examples use the installed `/usr/local/bin/wraith-crawler` launcher. In an editable development virtualenv, invoke `wraith-crawler` directly without `sudo`.
Use an absolute path for target files; the service account must be able to read the file. The managed launcher runs scans as `wraith-crawler`, so a private target file can be shared without making it world-readable:

```bash
sudo chgrp wraith-crawler /absolute/path/to/targets.txt
sudo chmod 0640 /absolute/path/to/targets.txt
```

Target files ignore blank lines and lines beginning with `#`, canonicalize URLs, and deduplicate them. An explicit `http://` or `https://` URL scans only that URL. A bare `host[:port][/path]` entry is expanded into HTTPS and HTTP targets, in that order. For example, `ac5603.customervoice360.com:443` scans both `https://ac5603.customervoice360.com/` and `http://ac5603.customervoice360.com:443/`. Explicit unsupported schemes remain invalid. Batch scans honor target concurrency; one target exception is returned independently and does not stop other targets.

`--plugin` may be repeated to select capabilities. `--exclude-plugin` may be repeated. `--profile`, `--llm`, `--llm-model`, `--environment`, `--output`, and `--verbose` control the assessment. `WRAITH_DATABASE_URL` is preferred over `--database-url` because command arguments may be visible to other local users.

`--profile active_safe` inherits the deep assessment and enables five evidence-gated active validators. It must be selected explicitly and some validators require protected proof fixtures; see [Active-Safe Validation Profile](active-safe.md).

Automatic `ssrf_validation` and `idor_validation` are included in standard/deep assessments but become applicable only when their protected callback or test-identity settings are present. Configure them through `/etc/wraith-crawler/runtime.env`, never CLI arguments; see [Automatic SSRF and IDOR Validation](active-validation.md).

Every successful target prints its persisted assessment ID. A fully failed batch exits nonzero; partial batch success still exposes failed targets in output.

The focused detection workflow includes its declared prerequisites: `seed_http` captures the initial response, `html_discovery` supplies evidence-derived in-scope paths, `cookie_security` inventories likely authentication/session cookies without retaining their values, `cms_detection` applies passive multi-signal fingerprints, and `directory_listing` performs bounded GET checks against at most 10 discovered directory candidates.
