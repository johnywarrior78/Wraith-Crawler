# Installation

## Supported production systems

The installer targets Debian, Ubuntu, and Kali. Run it from a fresh checkout as root:

```bash
sudo ./install.sh
```

It installs system dependencies, Python packaging support, Go/Node tooling, ProjectDiscovery HTTPX, Katana, Nuclei, Dalfox, SQLMap, Nikto, Retire.js, PostgreSQL, Docker, and Metabase. It uses the selected system Python interpreter, creates a service user, systemd API service, two bounded campaign workers, migrations, reporting views, a read-only reporting account, and nine Metabase dashboards.

Production installation uses a system Python 3.12+ interpreter directly—no virtual environment is created. Wraith and all of its Python dependencies are built into a fresh `/opt/wraith-crawler/.python-runtime` target directory. The installer validates imports and package-version consistency before atomically activating it. Runtime commands use Python's `-S` isolation together with that private import path, so global site-packages and stale compiled extensions are not visible. This prevents Wraith from replacing or inheriting Kali/Debian tools and compiled modules in `/usr/lib` or `/usr/local`, while retaining the operator's requirement to use the system interpreter rather than a venv. The selected absolute interpreter is recorded as `WRAITH_PYTHON_EXECUTABLE` in the protected runtime environment. A managed launcher is installed at `/usr/local/bin/wraith-crawler` with a PATH-visible `/usr/bin/wraith-crawler` command link; run operational commands as `sudo wraith-crawler ...`. The launcher loads `/etc/wraith-crawler/runtime.env`, activates the private import path without putting secrets on the command line, changes to the application directory, and drops privileges to the `wraith-crawler` service account.

ProjectDiscovery HTTPX is installed and identity-checked explicitly at `/usr/local/lib/wraith-crawler/bin/httpx`. Its private path avoids the identically named Python HTTPX console command in `/usr/local/bin`.

The private Python runtime is application code, not assessment data. Do not manually copy packages into it. Upgrade and Repair build a new directory, verify that Wraith, SQLAlchemy, and Psycopg all load from that directory, then replace the previous runtime. A failed build leaves the previous runtime intact.

External scanner state is owned by the `wraith-crawler` service account under `/var/lib/wraith-crawler`. CLI, installer checks, and systemd consistently set `HOME` and the XDG configuration/cache/data directories there. Nuclei templates are updated as the service account rather than root.

The database prompt requests host, port, database name, database username, password, and password confirmation. The password is hidden, non-empty, strength-checked, and URL-encoded by SQLAlchemy rather than interpolated. Existing roles or databases are never dropped; an existing role password is not silently replaced. The installer must connect with the exact supplied credentials before proceeding.

If multiple Python installations exist, set the interpreter explicitly: `sudo WRAITH_PYTHON_EXECUTABLE=/usr/local/bin/python3.12 ./install.sh`. That interpreter must provide `pip`; install the matching distribution package or run its supported `ensurepip` mechanism first.

The application administrator prompt is separate. Its password is hashed with Argon2id and never reused as a PostgreSQL credential.

## Campaign workers

The default configuration starts two instances of `wraith-crawler-worker@.service`. Each instance claims one durable target job at a time and has systemd CPU, memory, and process limits. Configure `queue.worker_count` before installation or Repair to change the number enabled by the installer. Existing extra instances are not automatically disabled when the count is reduced.

After installation, verify the queue services:

```bash
sudo systemctl status wraith-crawler-worker@1 wraith-crawler-worker@2
sudo wraith-crawler campaign list
```

Do not increase worker count merely to reduce elapsed time. Each worker can launch external scanners, so capacity planning must cover aggregate RAM, CPU, PostgreSQL connections, file descriptors, outbound traffic, and the target's authorized rate limits.

ARTEX is optional and is not installed by Wraith. If it is deployed separately, keep it loopback-only or behind TLS and follow [the ARTEX handoff guide](artex.md). Wraith's own campaign workers remain responsible for bulk target throughput.

## Non-interactive deployment

Provision the database and a mode-0640 environment file through a secret-management system, then run:

```bash
export WRAITH_DATABASE_URL='postgresql+psycopg://user:encoded-password@db.example/wraith_crawler'
alembic upgrade head
printf '%s\n' "$WRAITH_INITIAL_ADMIN_PASSWORD" | wraith-crawler admin create \
  --username "$WRAITH_INITIAL_ADMIN" --password-stdin --role admin
```

No default database or application password exists. Do not place credentials in source-controlled YAML, shell history, process arguments, or logs.

## Network exposure

The API and Metabase bind to loopback by default. Place a maintained reverse proxy with TLS, request limits, and appropriate identity controls in front of either service before remote exposure.
