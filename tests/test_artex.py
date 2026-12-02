from __future__ import annotations

import json

import httpx
import pytest

from wraith_crawler.api import create_app
from wraith_crawler.artex import ArtexError, ArtexService
from wraith_crawler.config import ArtexConfig


async def test_artex_handoff_is_exact_host_scoped_and_idempotent(
    database, config, populated_assessment
) -> None:
    requests: list[tuple[str, str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        requests.append((request.method, request.url.path, body))
        if request.url.path == "/api/auth/login":
            assert body == {"username": "ARTEX", "password": "artex-test-password"}
            return httpx.Response(200, json={"token": "session-token"})
        assert request.headers["Authorization"] == "Bearer session-token"
        if request.method == "POST" and request.url.path == "/api/tasks":
            assert body["target_gate"] is True
            assert body["seed_first_intent"] is False
            assert body["coverage_enabled"] is False
            assert body["intercept_rules"] == [
                {
                    "enabled": True,
                    "action": "allow",
                    "kind": "exact_domain",
                    "pattern": "training.example",
                    "note": f"Exact Wraith assessment scope {populated_assessment}",
                }
            ]
            assert "denial of service" in body["goal"]
            return httpx.Response(201, json={"id": "77", "status": "running"})
        if request.method == "POST" and request.url.path == "/api/tasks/77/scope":
            assert body["kind"] == "subdomain"
            assert body["value"] == "training.example"
            return httpx.Response(200, json={"id": 9})
        raise AssertionError(f"unexpected request {request.method} {request.url}")

    artex_config = ArtexConfig(enabled=True, password="artex-test-password")
    service = ArtexService(
        database,
        config.model_copy(update={"artex": artex_config}),
        transport=httpx.MockTransport(handler),
    )

    created = await service.promote(populated_assessment)
    repeated = await service.promote(populated_assessment)

    assert created["external_task_id"] == "77"
    assert repeated["id"] == created["id"]
    assert sum(path == "/api/tasks" for _, path, _ in requests) == 1
    assert "artex-test-password" not in json.dumps(service.tasks())


async def test_artex_status_sync_returns_bounded_finding_summary(
    database, config, populated_assessment
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth/login":
            return httpx.Response(200, json={"token": "session-token"})
        if request.method == "POST" and request.url.path == "/api/tasks":
            return httpx.Response(201, json={"id": "78", "status": "running"})
        if request.method == "POST" and request.url.path == "/api/tasks/78/scope":
            return httpx.Response(200, json={"id": 10})
        if request.method == "GET" and request.url.path == "/api/tasks/78":
            return httpx.Response(200, json={"id": "78", "status": "done"})
        if request.method == "GET" and request.url.path == "/api/exploration/findings":
            assert request.url.params["task"] == "78"
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "4",
                        "name": "Confirmed issue",
                        "severity": "high",
                        "verification_status": "verified",
                        "summary": "Reproduced safely",
                        "evidence": "sensitive raw evidence is intentionally not returned",
                    }
                ],
            )
        raise AssertionError(f"unexpected request {request.method} {request.url}")

    service = ArtexService(
        database,
        config.model_copy(
            update={"artex": ArtexConfig(enabled=True, password="artex-test-password")}
        ),
        transport=httpx.MockTransport(handler),
    )
    await service.promote(populated_assessment)

    result = await service.sync(populated_assessment)

    assert result["handoff"]["status"] == "done"
    assert result["handoff"]["finding_count"] == 1
    assert result["findings"][0]["name"] == "Confirmed issue"
    assert "evidence" not in result["findings"][0]


async def test_artex_requires_explicit_enablement(database, config) -> None:
    service = ArtexService(database, config)
    with pytest.raises(ArtexError, match="disabled"):
        await service.check()


async def test_artex_api_promotion_accepts_default_objective(
    database, config, admin, populated_assessment, monkeypatch
) -> None:
    async def fake_promote(self, assessment_id: str, objective: str | None = None):
        return {"assessment_id": assessment_id, "objective": objective}

    monkeypatch.setattr(ArtexService, "promote", fake_promote)
    transport = httpx.ASGITransport(app=create_app(config, database))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post(
            "/api/v1/auth/login",
            json={"username": "administrator", "password": "StrongPassword123!"},
        )
        response = await client.post(
            f"/api/v1/assessments/{populated_assessment}/artex",
            headers={"Authorization": f"Bearer {login.json()['session_token']}"},
        )

    assert response.status_code == 201
    assert response.json() == {"assessment_id": populated_assessment, "objective": None}
