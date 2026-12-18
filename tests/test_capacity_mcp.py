from __future__ import annotations

import sys
from pathlib import Path

import pytest

from wraith_crawler.capacity import worker_capacity_plan
from wraith_crawler.config import (
    MCPConfig,
    MCPServerConfig,
    MCPToolConfig,
    QueueConfig,
)
from wraith_crawler.mcp_bridge import MCPBridgeError, MCPBridgeService


def test_deep_worker_plan_accounts_for_bare_target_expansion(config) -> None:
    scaled = config.model_copy(
        update={
            "queue": QueueConfig(
                worker_count=8,
                worker_memory_mb=1536,
                host_reserved_memory_mb=4096,
                worker_cpu_cores=1.5,
                database_worker_limit=32,
            )
        }
    )
    plan = worker_capacity_plan(
        scaled,
        targets=7_000,
        schemeless=True,
        logical_cpus=16,
        memory_available_mb=32_768,
    )

    assert plan["safe_worker_limit"] == 10
    assert plan["recommended_workers"] == 8
    assert plan["campaign"]["estimated_jobs"] == 14_000
    assert plan["campaign"]["estimated_worker_waves"] == 1_750


def test_worker_plan_flags_a_count_above_host_capacity(config) -> None:
    plan = worker_capacity_plan(
        config,
        requested_workers=12,
        logical_cpus=8,
        memory_available_mb=16_384,
    )

    assert plan["safe_worker_limit"] == 5
    assert plan["recommended_workers"] == 5
    assert plan["within_safe_limit"] is False
    assert plan["warnings"]


def _mcp_config(config) -> object:
    fixture = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"
    return config.model_copy(
        update={
            "mcp": MCPConfig(
                enabled=True,
                servers={
                    "hexstrike": MCPServerConfig(
                        enabled=True,
                        command=sys.executable,
                        args=[str(fixture)],
                        timeout_seconds=5,
                        tools={"nuclei_scan": MCPToolConfig()},
                    )
                },
            )
        }
    )


@pytest.mark.asyncio
async def test_mcp_bridge_checks_allowlist_and_records_exact_assessment_target(
    database, config, populated_assessment
) -> None:
    service = MCPBridgeService(database, _mcp_config(config))

    checked = await service.check("hexstrike")
    assert checked[0]["available_allowlisted_tools"] == ["nuclei_scan"]

    result = await service.invoke(
        populated_assessment,
        "hexstrike",
        "nuclei_scan",
        confirmed_authorized=True,
    )
    assert result["status"] == "completed"
    assert result["target"] == "https://training.example/"
    assert result["result"]["structuredContent"]["received"] == {
        "target": "https://training.example/"
    }
    history = service.history(populated_assessment)
    assert history[0]["status"] == "completed"
    assert history[0]["tool"] == "nuclei_scan"


@pytest.mark.asyncio
async def test_mcp_bridge_requires_confirmation_and_rejects_non_allowlisted_tool(
    database, config, populated_assessment
) -> None:
    service = MCPBridgeService(database, _mcp_config(config))
    with pytest.raises(MCPBridgeError, match="confirm-authorized"):
        await service.invoke(
            populated_assessment,
            "hexstrike",
            "nuclei_scan",
            confirmed_authorized=False,
        )
    with pytest.raises(MCPBridgeError, match="not allowlisted"):
        await service.invoke(
            populated_assessment,
            "hexstrike",
            "execute_command",
            confirmed_authorized=True,
        )
