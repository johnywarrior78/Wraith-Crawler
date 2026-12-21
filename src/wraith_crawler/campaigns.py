from __future__ import annotations

import asyncio
import contextlib
import socket
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import chain
from typing import Any

from sqlalchemy import func, select, update

from .config import AppConfig
from .domain import TargetInput, redact_text, redact_url
from .engine import ScanEngine
from .enums import AssessmentStatus, ScanProfile
from .persistence.database import Database
from .persistence.models import Assessment, ScanCampaign, ScanJob


def utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class ClaimedScanJob:
    id: str
    campaign_id: str
    target: dict[str, Any]
    profile: str
    include_plugins: tuple[str, ...]
    exclude_plugins: tuple[str, ...]
    requested_by_id: str | None
    attempts: int


class CampaignQueue:
    """Durable, bounded scan queue backed by the application database."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def create_campaign(
        self,
        targets: Iterable[TargetInput],
        *,
        profile: ScanProfile,
        include_plugins: Iterable[str] | None = None,
        exclude_plugins: Iterable[str] | None = None,
        requested_by_id: str | None = None,
        name: str | None = None,
        max_attempts: int = 3,
        chunk_size: int = 500,
    ) -> str:
        iterator = iter(targets)
        try:
            first = next(iterator)
        except StopIteration as exc:
            raise ValueError("a campaign requires at least one target") from exc

        includes = sorted(set(include_plugins or []))
        excludes = sorted(set(exclude_plugins or []))
        with self.database.session() as session:
            campaign = ScanCampaign(
                name=name,
                requested_by_id=requested_by_id,
                status="ingesting",
                profile=profile.value,
                include_plugins=includes,
                exclude_plugins=excludes,
            )
            session.add(campaign)
            session.flush()
            campaign_id = campaign.id

        try:
            seen: set[str] = set()
            chunk: list[ScanJob] = []
            imported = 0
            for target in chain((first,), iterator):
                if target.url in seen:
                    continue
                seen.add(target.url)
                chunk.append(
                    ScanJob(
                        campaign_id=campaign_id,
                        target_url=target.url,
                        target=target.model_dump(mode="json"),
                        status="queued",
                        max_attempts=max_attempts,
                    )
                )
                if len(chunk) >= chunk_size:
                    imported += self._insert_chunk(campaign_id, chunk)
                    chunk = []
            if chunk:
                imported += self._insert_chunk(campaign_id, chunk)
            if imported == 0:
                raise ValueError("campaign target input contained no usable targets")
        except Exception:
            with self.database.session() as session:
                campaign = session.get(ScanCampaign, campaign_id)
                if campaign:
                    campaign.status = "failed"
                    campaign.completed_at = utcnow()
            raise
        with self.database.session() as session:
            campaign = session.get(ScanCampaign, campaign_id)
            if not campaign:
                raise LookupError(f"campaign not found: {campaign_id}")
            campaign.status = "queued"
        return campaign_id

    def _insert_chunk(self, campaign_id: str, jobs: list[ScanJob]) -> int:
        with self.database.session() as session:
            campaign = session.get(ScanCampaign, campaign_id)
            if not campaign:
                raise LookupError(f"campaign not found: {campaign_id}")
            session.add_all(jobs)
            count = len(jobs)
            campaign.total_jobs += count
            campaign.queued_jobs += count
            return count

    def requeue_expired(self) -> int:
        current = utcnow()
        affected: set[str] = set()
        with self.database.session() as session:
            jobs = list(
                session.scalars(
                    select(ScanJob)
                    .where(
                        ScanJob.status == "running",
                        ScanJob.lease_expires_at.is_not(None),
                        ScanJob.lease_expires_at < current,
                    )
                    .with_for_update(skip_locked=True)
                )
            )
            for job in jobs:
                affected.add(job.campaign_id)
                campaign = session.get(ScanCampaign, job.campaign_id)
                if job.assessment_id:
                    assessment = session.get(Assessment, job.assessment_id)
                    if assessment and assessment.status == AssessmentStatus.RUNNING.value:
                        assessment.status = AssessmentStatus.FAILED.value
                        assessment.completed_at = current
                        assessment.failure_summary = "Campaign worker lease expired"
                job.last_error = "Campaign worker lease expired"
                job.lease_owner = None
                job.lease_expires_at = None
                job.heartbeat_at = None
                if campaign and campaign.status == "cancelled":
                    job.status = "cancelled"
                    job.completed_at = current
                elif job.attempts >= job.max_attempts:
                    job.status = "failed"
                    job.completed_at = current
                else:
                    job.status = "queued"
                    job.available_at = current
                    job.assessment_id = None
            session.flush()
            for campaign_id in affected:
                self._refresh_campaign(session, campaign_id, current)
            return len(jobs)

    def claim(self, worker_id: str, lease_seconds: int) -> ClaimedScanJob | None:
        self.requeue_expired()
        current = utcnow()
        with self.database.session() as session:
            row = session.execute(
                select(ScanJob, ScanCampaign)
                .join(ScanCampaign, ScanCampaign.id == ScanJob.campaign_id)
                .where(
                    ScanJob.status == "queued",
                    ScanJob.available_at <= current,
                    ScanCampaign.status.in_(("queued", "running")),
                )
                .order_by(ScanJob.priority.desc(), ScanJob.created_at, ScanJob.id)
                .limit(1)
                .with_for_update(of=(ScanJob, ScanCampaign), skip_locked=True)
            ).first()
            if row is None:
                return None
            job, campaign = row
            job.status = "running"
            job.attempts += 1
            job.lease_owner = worker_id
            job.heartbeat_at = current
            job.lease_expires_at = current + timedelta(seconds=lease_seconds)
            job.started_at = job.started_at or current
            job.completed_at = None
            campaign.status = "running"
            campaign.started_at = campaign.started_at or current
            campaign.completed_at = None
            session.flush()
            self._refresh_campaign(session, campaign.id, current)
            return ClaimedScanJob(
                id=job.id,
                campaign_id=campaign.id,
                target=dict(job.target),
                profile=campaign.profile,
                include_plugins=tuple(campaign.include_plugins),
                exclude_plugins=tuple(campaign.exclude_plugins),
                requested_by_id=campaign.requested_by_id,
                attempts=job.attempts,
            )

    def attach_assessment(self, job_id: str, worker_id: str, assessment_id: str) -> bool:
        with self.database.session() as session:
            job = session.scalar(
                select(ScanJob)
                .where(
                    ScanJob.id == job_id,
                    ScanJob.status == "running",
                    ScanJob.lease_owner == worker_id,
                )
                .with_for_update()
            )
            if not job:
                return False
            job.assessment_id = assessment_id
            return True

    def heartbeat(self, job_id: str, worker_id: str, lease_seconds: int) -> bool:
        current = utcnow()
        with self.database.session() as session:
            job = session.scalar(
                select(ScanJob)
                .where(
                    ScanJob.id == job_id,
                    ScanJob.status == "running",
                    ScanJob.lease_owner == worker_id,
                )
                .with_for_update()
            )
            if not job:
                return False
            job.heartbeat_at = current
            job.lease_expires_at = current + timedelta(seconds=lease_seconds)
            return True

    def complete(self, job_id: str, worker_id: str, assessment_id: str) -> bool:
        current = utcnow()
        with self.database.session() as session:
            job = self._owned_job(session, job_id, worker_id)
            if not job:
                return False
            job.status = "completed"
            job.assessment_id = assessment_id
            job.completed_at = current
            job.last_error = None
            self._clear_lease(job)
            session.flush()
            self._refresh_campaign(session, job.campaign_id, current)
            return True

    def fail(self, job_id: str, worker_id: str, error: str) -> bool:
        current = utcnow()
        with self.database.session() as session:
            job = self._owned_job(session, job_id, worker_id)
            if not job:
                return False
            job.last_error = redact_text(error)[:4000]
            self._clear_lease(job)
            campaign = session.get(ScanCampaign, job.campaign_id)
            if campaign and campaign.status == "cancelled":
                job.status = "cancelled"
                job.completed_at = current
            elif job.attempts < job.max_attempts:
                job.status = "queued"
                job.available_at = current + timedelta(seconds=min(300, 2**job.attempts))
                job.assessment_id = None
            else:
                job.status = "failed"
                job.completed_at = current
            session.flush()
            self._refresh_campaign(session, job.campaign_id, current)
            return True

    def retry_failed(self, campaign_id: str) -> int:
        current = utcnow()
        with self.database.session() as session:
            campaign = session.get(ScanCampaign, campaign_id)
            if not campaign:
                raise LookupError(f"campaign not found: {campaign_id}")
            if campaign.status == "cancelled":
                raise ValueError("a stopped campaign cannot retry failed jobs")
            jobs = list(
                session.scalars(
                    select(ScanJob)
                    .where(ScanJob.campaign_id == campaign_id, ScanJob.status == "failed")
                    .with_for_update()
                )
            )
            if not jobs:
                return 0
            for job in jobs:
                job.status = "queued"
                job.attempts = 0
                job.available_at = current
                job.completed_at = None
                job.assessment_id = None
                job.last_error = None
                self._clear_lease(job)
            session.flush()
            self._refresh_campaign(session, campaign_id, current)
            return len(jobs)

    def stop(self, campaign_id: str) -> dict[str, Any]:
        """Stop new work and cancel every target that has not been claimed."""

        current = utcnow()
        with self.database.session() as session:
            campaign = session.scalar(
                select(ScanCampaign)
                .where(ScanCampaign.id == campaign_id)
                .with_for_update()
            )
            if not campaign:
                raise LookupError(f"campaign not found: {campaign_id}")
            if campaign.status in {"completed", "partial", "failed"}:
                raise ValueError(
                    f"campaign {campaign_id} is already terminal ({campaign.status})"
                )
            campaign.status = "cancelled"
            campaign.completed_at = campaign.completed_at or current

        # Commit the campaign state first. Claims require a queued/running
        # campaign, so no worker beginning after this point can take new work.
        with self.database.session() as session:
            session.execute(
                update(ScanJob)
                .where(
                    ScanJob.campaign_id == campaign_id,
                    ScanJob.status == "queued",
                )
                .values(
                    status="cancelled",
                    completed_at=current,
                    lease_owner=None,
                    lease_expires_at=None,
                    heartbeat_at=None,
                )
            )
            session.flush()
            self._refresh_campaign(session, campaign_id, current)
            campaign = session.get(ScanCampaign, campaign_id)
            assert campaign is not None
            return {
                "campaign_id": campaign_id,
                "status": campaign.status,
                "cancelled_jobs": campaign.cancelled_jobs,
                "running_jobs": campaign.running_jobs,
                "completed_jobs": campaign.completed_jobs,
                "failed_jobs": campaign.failed_jobs,
            }

    def campaign(self, campaign_id: str) -> dict[str, Any] | None:
        with self.database.session() as session:
            campaign = session.get(ScanCampaign, campaign_id)
            return self._campaign_dict(campaign) if campaign else None

    def campaigns(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.database.session() as session:
            rows = session.scalars(
                select(ScanCampaign).order_by(ScanCampaign.created_at.desc()).limit(limit)
            )
            return [self._campaign_dict(row) for row in rows]

    def jobs(self, campaign_id: str, *, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        with self.database.session() as session:
            rows = session.scalars(
                select(ScanJob)
                .where(ScanJob.campaign_id == campaign_id)
                .order_by(ScanJob.created_at, ScanJob.id)
                .offset(offset)
                .limit(limit)
            )
            return [self._job_dict(row) for row in rows]

    @staticmethod
    def _owned_job(session: Any, job_id: str, worker_id: str) -> ScanJob | None:
        return session.scalar(
            select(ScanJob)
            .where(
                ScanJob.id == job_id,
                ScanJob.status == "running",
                ScanJob.lease_owner == worker_id,
            )
            .with_for_update()
        )

    @staticmethod
    def _clear_lease(job: ScanJob) -> None:
        job.lease_owner = None
        job.lease_expires_at = None
        job.heartbeat_at = None

    @staticmethod
    def _refresh_campaign(session: Any, campaign_id: str, current: datetime) -> None:
        campaign = session.get(ScanCampaign, campaign_id)
        if not campaign:
            return
        counts = {
            str(status): int(count)
            for status, count in session.execute(
                select(ScanJob.status, func.count(ScanJob.id))
                .where(ScanJob.campaign_id == campaign_id)
                .group_by(ScanJob.status)
            )
        }
        campaign.total_jobs = sum(counts.values())
        campaign.queued_jobs = counts.get("queued", 0)
        campaign.running_jobs = counts.get("running", 0)
        campaign.completed_jobs = counts.get("completed", 0)
        campaign.failed_jobs = counts.get("failed", 0)
        campaign.cancelled_jobs = counts.get("cancelled", 0)
        if campaign.status == "cancelled":
            return
        if campaign.running_jobs:
            campaign.status = "running"
        elif campaign.queued_jobs:
            campaign.status = "running" if campaign.started_at else "queued"
        elif campaign.total_jobs and campaign.completed_jobs + campaign.failed_jobs == campaign.total_jobs:
            campaign.completed_at = current
            if campaign.failed_jobs == 0:
                campaign.status = "completed"
            elif campaign.completed_jobs:
                campaign.status = "partial"
            else:
                campaign.status = "failed"

    @staticmethod
    def _campaign_dict(row: ScanCampaign) -> dict[str, Any]:
        return {
            "id": row.id,
            "name": row.name,
            "status": row.status,
            "profile": row.profile,
            "include_plugins": row.include_plugins,
            "exclude_plugins": row.exclude_plugins,
            "total_jobs": row.total_jobs,
            "queued_jobs": row.queued_jobs,
            "running_jobs": row.running_jobs,
            "completed_jobs": row.completed_jobs,
            "failed_jobs": row.failed_jobs,
            "cancelled_jobs": row.cancelled_jobs,
            "created_at": row.created_at.isoformat(),
            "started_at": row.started_at.isoformat() if row.started_at else None,
            "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        }

    @staticmethod
    def _job_dict(row: ScanJob) -> dict[str, Any]:
        return {
            "id": row.id,
            "campaign_id": row.campaign_id,
            "assessment_id": row.assessment_id,
            "target_url": redact_url(row.target_url),
            "status": row.status,
            "attempts": row.attempts,
            "max_attempts": row.max_attempts,
            "lease_owner": row.lease_owner,
            "lease_expires_at": row.lease_expires_at.isoformat() if row.lease_expires_at else None,
            "last_error": row.last_error,
            "created_at": row.created_at.isoformat(),
            "started_at": row.started_at.isoformat() if row.started_at else None,
            "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        }


class CampaignWorker:
    def __init__(
        self,
        database: Database,
        config: AppConfig,
        *,
        worker_id: str | None = None,
    ) -> None:
        self.database = database
        self.config = config
        self.queue = CampaignQueue(database)
        self.worker_id = worker_id or f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"

    async def run(self, *, once: bool = False, max_jobs: int | None = None) -> int:
        processed = 0
        while max_jobs is None or processed < max_jobs:
            claimed = await self.run_once()
            if claimed:
                processed += 1
                if once:
                    break
                continue
            if once:
                break
            await asyncio.sleep(self.config.queue.poll_seconds)
        return processed

    async def run_once(self) -> bool:
        job = await asyncio.to_thread(
            self.queue.claim, self.worker_id, self.config.queue.lease_seconds
        )
        if job is None:
            return False

        target = TargetInput.model_validate(job.target)
        rate = self.config.rate.model_copy(
            update={
                "target_concurrency": 1,
                "plugin_concurrency": self.config.queue.worker_plugin_concurrency,
            }
        )
        job_config = self.config.model_copy(
            update={"profile": ScanProfile(job.profile), "rate": rate}
        )
        engine = ScanEngine(self.database, job_config)
        heartbeat = asyncio.create_task(self._heartbeat(job.id))
        prepared: tuple[str, str] | None = None
        scan_task: asyncio.Task[str] | None = None
        try:
            prepared = await asyncio.to_thread(
                engine.prepare_assessment, target, job.requested_by_id
            )
            attached = await asyncio.to_thread(
                self.queue.attach_assessment, job.id, self.worker_id, prepared[1]
            )
            if not attached:
                raise RuntimeError("worker lost the job lease before assessment start")
            scan_task = asyncio.create_task(
                engine.scan(
                    target,
                    include_plugins=list(job.include_plugins) or None,
                    exclude_plugins=list(job.exclude_plugins),
                    requested_by_id=job.requested_by_id,
                    prepared_assessment=prepared,
                )
            )
            done, _ = await asyncio.wait(
                {scan_task, heartbeat}, return_when=asyncio.FIRST_COMPLETED
            )
            if heartbeat in done:
                scan_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await scan_task
                await heartbeat
                raise RuntimeError("worker lost the job lease during assessment")
            assessment_id = await scan_task
            completed = await asyncio.to_thread(
                self.queue.complete, job.id, self.worker_id, assessment_id
            )
            if not completed:
                raise RuntimeError("worker lost the job lease before completion")
        except Exception as exc:
            if prepared is not None:
                await asyncio.to_thread(
                    self._fail_running_assessment,
                    prepared[1],
                    f"Campaign worker failed: {type(exc).__name__}: {exc}",
                )
            await asyncio.to_thread(
                self.queue.fail, job.id, self.worker_id, f"{type(exc).__name__}: {exc}"
            )
        finally:
            if scan_task is not None and not scan_task.done():
                scan_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await scan_task
            heartbeat.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await heartbeat
        return True

    async def _heartbeat(self, job_id: str) -> None:
        while True:
            await asyncio.sleep(self.config.queue.heartbeat_seconds)
            renewed = await asyncio.to_thread(
                self.queue.heartbeat,
                job_id,
                self.worker_id,
                self.config.queue.lease_seconds,
            )
            if not renewed:
                raise RuntimeError("campaign job lease is no longer owned by this worker")

    def _fail_running_assessment(self, assessment_id: str, message: str) -> None:
        with self.database.session() as session:
            assessment = session.get(Assessment, assessment_id)
            if assessment and assessment.status == AssessmentStatus.RUNNING.value:
                assessment.status = AssessmentStatus.FAILED.value
                assessment.completed_at = utcnow()
                assessment.failure_summary = redact_text(message)[:4000]
