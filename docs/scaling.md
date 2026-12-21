# Large-campaign scaling

Wraith's PostgreSQL queue is the execution boundary for large inventories. Do not run 7,000 targets through the inline batch path. Queue the campaign so target ingestion is streamed, work survives process restarts, leases recover interrupted jobs, and each worker handles only one target at a time.

Bare hosts expand to two jobs—HTTPS first, then HTTP—so 7,000 schemeless entries can produce up to 14,000 target jobs:

```bash
sudo wraith-crawler-workers plan --targets 7000 --schemeless --requested 8
sudo wraith-crawler-workers set 8
sudo wraith-crawler --file /absolute/path/urls.txt \
  --profile deep --enqueue --campaign-name "Authorized deep inventory"
```

`plan` reads current available memory and logical CPU count, then compares them with:

- `queue.worker_memory_mb`, matching the default systemd `MemoryMax=1536M`;
- `queue.host_reserved_memory_mb`, reserved for PostgreSQL, Metabase, the API, and the OS;
- `queue.worker_cpu_cores`, matching deep scanners' CPU demand;
- `queue.worker_database_pool_size`, `queue.worker_database_max_overflow`, `queue.database_connection_budget`, and `queue.database_worker_limit`, leaving PostgreSQL connections for the API, reports, and maintenance.

The lowest constraint becomes `safe_worker_limit`. `set` refuses a higher count unless `--force` is supplied. Force is appropriate only after real load testing and an explicit review of PostgreSQL `max_connections`, file descriptors, storage I/O, outbound bandwidth, and the authorized rate limit. It does not enlarge the systemd memory cap.

Keep `queue.worker_plugin_concurrency` at 2 for deep campaigns initially. Increasing workers and per-worker plugin concurrency at the same time multiplies external scanner processes and defeats the capacity calculation.

For new environments the default is four workers. An upgraded environment preserves its current count. Scale it explicitly and verify:

```bash
sudo wraith-crawler-workers status
sudo journalctl -u 'wraith-crawler-worker@*' --since today
sudo wraith-crawler campaign status CAMPAIGN_ID
```

Stop a specific campaign without stopping the shared workers:

```bash
sudo wraith-crawler campaign stop CAMPAIGN_ID
```

Unclaimed jobs are cancelled immediately. A target already running is allowed to finish; the campaign remains `cancelled` and workers continue serving other campaigns.

If the whole inventory truly requires deep scanning, run a small representative canary campaign first and observe peak RSS, CPU, PostgreSQL connections, disk growth, and target-side throttling. For most inventories, a `discovery_only` first pass followed by deep campaigns for reachable, relevant origins is faster and produces less target noise without weakening the queue's durability.
