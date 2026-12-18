from __future__ import annotations

import math
import os
from pathlib import Path
from typing import Any

from .config import AppConfig


def available_memory_mb(meminfo_path: Path = Path("/proc/meminfo")) -> int | None:
    """Return currently available memory without adding a runtime dependency."""

    try:
        for line in meminfo_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass

    try:
        pages = os.sysconf("SC_AVPHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        return int(pages * page_size) // (1024 * 1024)
    except (AttributeError, OSError, TypeError, ValueError):
        return None


def worker_capacity_plan(
    config: AppConfig,
    *,
    requested_workers: int | None = None,
    targets: int | None = None,
    schemeless: bool = False,
    logical_cpus: int | None = None,
    memory_available_mb: int | None = None,
) -> dict[str, Any]:
    """Calculate a conservative single-host worker ceiling for deep scans."""

    requested = requested_workers or config.queue.worker_count
    cpus = logical_cpus if logical_cpus is not None else (os.cpu_count() or 1)
    memory_mb = (
        memory_available_mb
        if memory_available_mb is not None
        else available_memory_mb()
    )
    cpu_limit = max(1, math.floor(cpus / config.queue.worker_cpu_cores))
    memory_limit: int | None = None
    if memory_mb is not None:
        usable_memory = max(0, memory_mb - config.queue.host_reserved_memory_mb)
        memory_limit = max(1, usable_memory // config.queue.worker_memory_mb)

    per_worker_connections = (
        config.queue.worker_database_pool_size
        + config.queue.worker_database_max_overflow
    )
    connection_limit = max(
        1, config.queue.database_connection_budget // per_worker_connections
    )
    database_limit = min(config.queue.database_worker_limit, connection_limit)
    limits = [64, database_limit, cpu_limit]
    if memory_limit is not None:
        limits.append(memory_limit)
    safe_limit = max(1, min(limits))
    recommended = min(requested, safe_limit)
    jobs = targets * (2 if schemeless else 1) if targets is not None else None
    waves = math.ceil(jobs / requested) if jobs is not None and jobs > 0 else None

    constraints = {
        "cpu": cpu_limit,
        "memory": memory_limit,
        "database": database_limit,
        "software": 64,
    }
    binding = [name for name, value in constraints.items() if value == safe_limit]
    warnings: list[str] = []
    if requested > safe_limit:
        warnings.append(
            f"requested worker count {requested} exceeds the conservative host limit {safe_limit}"
        )
    if memory_mb is None:
        warnings.append("available memory could not be measured; the memory constraint was omitted")
    if schemeless:
        warnings.append("schemeless inputs expand to both HTTPS and HTTP jobs")

    return {
        "requested_workers": requested,
        "recommended_workers": recommended,
        "safe_worker_limit": safe_limit,
        "within_safe_limit": requested <= safe_limit,
        "binding_constraints": binding,
        "host": {
            "logical_cpus": cpus,
            "available_memory_mb": memory_mb,
            "reserved_memory_mb": config.queue.host_reserved_memory_mb,
        },
        "per_worker": {
            "memory_mb": config.queue.worker_memory_mb,
            "cpu_cores": config.queue.worker_cpu_cores,
            "plugin_concurrency": config.queue.worker_plugin_concurrency,
            "target_concurrency": 1,
            "database_connection_ceiling": per_worker_connections,
        },
        "limits": constraints,
        "campaign": {
            "input_targets": targets,
            "estimated_jobs": jobs,
            "estimated_worker_waves": waves,
        },
        "warnings": warnings,
    }
