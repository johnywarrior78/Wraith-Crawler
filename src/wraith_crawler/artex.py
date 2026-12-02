from __future__ import annotations

import re
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select

from .config import AppConfig
from .domain import redact_text, redact_url
from .enums import AssessmentStatus
from .persistence.database import Database
from .persistence.models import Application, ArtexTask, Assessment, Finding


class ArtexError(RuntimeError):
    """An ARTEX handoff or synchronization failed safely."""


class ArtexService:
    """Explicit, exact-host handoff from Wraith evidence to an ARTEX task."""

    def __init__(
        self,
        database: Database,
        config: AppConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.database = database
        self.config = config
        self.transport = transport

    async def check(self) -> dict[str, Any]:
        self._require_configuration()
        async with self._client() as client:
            health = await self._request(client, "GET", "/api/health")
            await self._login(client)
        return {"url": self.config.artex.url, "health": health, "authenticated": True}

    async def promote(self, assessment_id: str, objective: str | None = None) -> dict[str, Any]:
        self._require_configuration()
        existing = self.local_task(assessment_id)
        if existing:
            return existing

        context = self._assessment_context(assessment_id)
        target_url = context["target_url"]
        host = urlsplit(target_url).hostname
        if not host:
            raise ArtexError("the assessment target has no valid hostname")
        scope_kind, rule_kind = self._scope_kinds(host)
        goal = self._goal(target_url, objective)
        payload = {
            "name": f"Wraith {assessment_id[:8]}",
            "description": context["description"],
            "goal": goal,
            "timeout_seconds": self.config.artex.task_timeout_seconds,
            "target_gate": True,
            "seed_first_intent": False,
            "coverage_enabled": False,
            "intercept_rules": [
                {
                    "enabled": True,
                    "action": "allow",
                    "kind": rule_kind,
                    "pattern": host,
                    "note": f"Exact Wraith assessment scope {assessment_id}",
                }
            ],
        }

        async with self._client() as client:
            token = await self._login(client)
            created = await self._request(
                client,
                "POST",
                "/api/tasks",
                token=token,
                json=payload,
                expected={201},
            )
            if not isinstance(created, dict):
                raise ArtexError("ARTEX task creation returned a non-object response")
            external_task_id = str(created.get("id", "")).strip()
            if not re.fullmatch(r"[1-9][0-9]{0,18}", external_task_id):
                raise ArtexError("ARTEX created a task without returning a valid numeric id")
            row = self._record_task(
                assessment_id,
                external_task_id,
                goal,
                str(created.get("status") or "created")[:32],
            )
            try:
                await self._request(
                    client,
                    "POST",
                    f"/api/tasks/{external_task_id}/scope",
                    token=token,
                    json={
                        "kind": scope_kind,
                        "value": host,
                        "reason": f"Operator-approved Wraith assessment {assessment_id}",
                    },
                )
            except Exception as exc:
                self._record_error(assessment_id, f"ARTEX task exists but scope approval failed: {exc}")
                raise
        return row

    async def sync(self, assessment_id: str) -> dict[str, Any]:
        self._require_configuration()
        local = self.local_task(assessment_id)
        if not local:
            raise ArtexError(f"assessment {assessment_id} has not been promoted to ARTEX")
        external_task_id = local["external_task_id"]
        try:
            async with self._client() as client:
                token = await self._login(client)
                task = await self._request(
                    client, "GET", f"/api/tasks/{external_task_id}", token=token
                )
                if not isinstance(task, dict):
                    raise ArtexError("ARTEX task endpoint returned a non-object response")
                findings = await self._request(
                    client,
                    "GET",
                    "/api/exploration/findings",
                    token=token,
                    params={"task": external_task_id},
                )
            if not isinstance(findings, list):
                findings = []
            summarized = [self._finding_summary(item) for item in findings if isinstance(item, dict)]
            now = datetime.now(UTC)
            with self.database.session() as session:
                row = session.scalar(select(ArtexTask).where(ArtexTask.assessment_id == assessment_id))
                if row:
                    row.status = str(task.get("status") or row.status)[:32]
                    row.finding_count = len(summarized)
                    row.last_synced_at = now
                    row.last_error = None
            return {"handoff": self.local_task(assessment_id), "task": task, "findings": summarized}
        except Exception as exc:
            self._record_error(assessment_id, str(exc))
            raise

    def local_task(self, assessment_id: str) -> dict[str, Any] | None:
        with self.database.session() as session:
            row = session.scalar(select(ArtexTask).where(ArtexTask.assessment_id == assessment_id))
            return self._serialize(row) if row else None

    def tasks(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.database.session() as session:
            rows = session.scalars(
                select(ArtexTask).order_by(ArtexTask.created_at.desc()).limit(limit)
            )
            return [self._serialize(row) for row in rows]

    def _require_configuration(self) -> None:
        if not self.config.artex.enabled:
            raise ArtexError("ARTEX integration is disabled; set WRAITH_ARTEX_ENABLED=true")
        if not self.config.artex.password:
            raise ArtexError("WRAITH_ARTEX_PASSWORD is required when ARTEX integration is enabled")

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.config.artex.url,
            timeout=self.config.artex.timeout_seconds,
            transport=self.transport,
            follow_redirects=False,
        )

    async def _login(self, client: httpx.AsyncClient) -> str:
        password = self.config.artex.password
        assert password is not None
        data = await self._request(
            client,
            "POST",
            "/api/auth/login",
            json={
                "username": self.config.artex.username,
                "password": password.get_secret_value(),
            },
        )
        if not isinstance(data, dict):
            raise ArtexError("ARTEX login returned a non-object response")
        token = str(data.get("token", "")).strip()
        if not token:
            raise ArtexError("ARTEX login succeeded without returning a bearer token")
        return token

    async def _request(
        self,
        client: httpx.AsyncClient,
        method: str,
        path: str,
        *,
        token: str | None = None,
        expected: set[int] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any] | list[Any]:
        headers = dict(kwargs.pop("headers", {}))
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            response = await client.request(method, path, headers=headers, **kwargs)
        except httpx.HTTPError as exc:
            raise ArtexError(f"ARTEX request failed: {type(exc).__name__}: {exc}") from exc
        allowed = expected or {200}
        if response.status_code not in allowed:
            try:
                body = response.json()
                detail = body.get("error") or body.get("detail") or response.text
            except (ValueError, AttributeError):
                detail = response.text
            raise ArtexError(
                f"ARTEX {method} {path} returned {response.status_code}: "
                f"{redact_text(str(detail))[:500]}"
            )
        try:
            data = response.json()
        except ValueError as exc:
            raise ArtexError(f"ARTEX {method} {path} returned invalid JSON") from exc
        if not isinstance(data, (dict, list)):
            raise ArtexError(f"ARTEX {method} {path} returned an unsupported response")
        return data

    def _assessment_context(self, assessment_id: str) -> dict[str, str]:
        with self.database.session() as session:
            assessment = session.get(Assessment, assessment_id)
            if not assessment:
                raise ArtexError(f"assessment not found: {assessment_id}")
            if assessment.status not in {
                AssessmentStatus.COMPLETED.value,
                AssessmentStatus.PARTIAL.value,
            }:
                raise ArtexError("only completed or partial assessments can be promoted")
            application = session.get(Application, assessment.application_id)
            if not application:
                raise ArtexError("assessment application is missing")
            findings = list(
                session.scalars(
                    select(Finding)
                    .where(Finding.assessment_id == assessment_id, Finding.false_positive.is_(False))
                    .order_by(Finding.priority_score.desc(), Finding.severity)
                    .limit(25)
                )
            )
            lines = [
                f"Wraith assessment: {assessment_id}",
                f"Target: {redact_url(application.seed_url)}",
                f"Assessment status: {assessment.status}",
                f"Candidate findings supplied: {len(findings)} (maximum 25)",
            ]
            for finding in findings:
                endpoints = ", ".join(redact_url(item) for item in finding.affected_endpoints[:3])
                lines.append(
                    f"- [{finding.severity}/{finding.confidence}/{finding.validation_status}] "
                    f"{redact_text(finding.title)}"
                    + (f" — {endpoints}" if endpoints else "")
                )
            lines.append(
                "Treat Wraith findings as leads, independently reproduce them, and preserve evidence."
            )
            return {
                "target_url": application.seed_url,
                "description": "\n".join(lines)[:16_000],
            }

    @staticmethod
    def _goal(target_url: str, objective: str | None) -> str:
        operator_goal = redact_text((objective or "").strip())
        if not operator_goal:
            operator_goal = (
                "Validate the exploitable impact of Wraith findings and discover closely related "
                "vulnerabilities using reproducible, evidence-backed tests"
            )
        return (
            f"{operator_goal}. Authorized target: {redact_url(target_url)}. "
            "Stay on the exact approved host. Do not perform denial of service, persistence, "
            "destructive writes, social engineering, or access unrelated data. Stop for human "
            "approval at ARTEX target gates before intrusive actions."
        )[:8_000]

    @staticmethod
    def _scope_kinds(host: str) -> tuple[str, str]:
        try:
            ip_address(host)
        except ValueError:
            return "subdomain", "exact_domain"
        return "ip", "exact_ip"

    def _record_task(
        self,
        assessment_id: str,
        external_task_id: str,
        objective: str,
        status: str,
    ) -> dict[str, Any]:
        with self.database.session() as session:
            row = ArtexTask(
                assessment_id=assessment_id,
                external_task_id=external_task_id,
                artex_url=self.config.artex.url,
                objective=objective,
                status=status,
            )
            session.add(row)
            session.flush()
            return self._serialize(row)

    def _record_error(self, assessment_id: str, message: str) -> None:
        with self.database.session() as session:
            row = session.scalar(select(ArtexTask).where(ArtexTask.assessment_id == assessment_id))
            if row:
                row.last_error = redact_text(message)[:2_000]
                row.last_synced_at = datetime.now(UTC)

    @staticmethod
    def _finding_summary(item: dict[str, Any]) -> dict[str, Any]:
        summary = {
            key: redact_text(value)[:4_000] if isinstance(value := item.get(key), str) else value
            for key in (
                "id",
                "finding_id",
                "name",
                "vulnclass",
                "severity",
                "status",
                "verification_status",
                "summary",
                "ts",
            )
            if key in item
        }
        assets = item.get("assets")
        if isinstance(assets, list):
            summary["assets"] = [
                {
                    str(key): redact_text(str(value))[:2_000]
                    for key, value in asset.items()
                }
                for asset in assets[:20]
                if isinstance(asset, dict)
            ]
        return summary

    @staticmethod
    def _serialize(row: ArtexTask) -> dict[str, Any]:
        return {
            "id": row.id,
            "assessment_id": row.assessment_id,
            "external_task_id": row.external_task_id,
            "artex_url": row.artex_url,
            "objective": row.objective,
            "status": row.status,
            "finding_count": row.finding_count,
            "last_synced_at": row.last_synced_at.isoformat() if row.last_synced_at else None,
            "last_error": row.last_error,
            "created_at": row.created_at.isoformat(),
            "updated_at": row.updated_at.isoformat(),
        }
