from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from wraith_crawler.api import create_app
from wraith_crawler.campaigns import CampaignQueue, CampaignWorker
from wraith_crawler.cli import iter_targets, parser
from wraith_crawler.domain import TargetInput
from wraith_crawler.enums import ScanProfile
from wraith_crawler.persistence.models import Application, Assessment, ScanJob


def test_streamed_campaign_deduplicates_and_persists_jobs(database, tmp_path: Path) -> None:
    target_file = tmp_path / "targets.txt"
    target_file.write_text(
        "# authorized inventory\nexample.com\nhttps://example.com/\nother.example:8443\n"
    )

    queue = CampaignQueue(database)
    campaign_id = queue.create_campaign(
        iter_targets(None, str(target_file)),
        profile=ScanProfile.DISCOVERY_ONLY,
        chunk_size=2,
    )

    campaign = queue.campaign(campaign_id)
    assert campaign is not None
    assert campaign["total_jobs"] == 4
    assert campaign["queued_jobs"] == 4
    assert [job["target_url"] for job in queue.jobs(campaign_id)] == [
        "https://example.com/",
        "http://example.com/",
        "https://other.example:8443/",
        "http://other.example:8443/",
    ]


def test_job_lease_completion_and_campaign_counts(database) -> None:
    queue = CampaignQueue(database)
    campaign_id = queue.create_campaign(
        [TargetInput(url="https://one.example")], profile=ScanProfile.QUICK
    )

    claimed = queue.claim("worker-one", 300)
    assert claimed is not None
    assert claimed.campaign_id == campaign_id
    assert queue.heartbeat(claimed.id, "worker-one", 300) is True
    with database.session() as session:
        application = Application(
            name="Lease fixture",
            seed_url="https://one.example/",
            normalized_origin="https://one.example",
            scope={},
        )
        session.add(application)
        session.flush()
        assessment = Assessment(
            application_id=application.id,
            status="completed",
            profile="quick",
            configuration_snapshot={},
            tool_versions={},
        )
        session.add(assessment)
        session.flush()
        assessment_id = assessment.id
    assert queue.complete(claimed.id, "worker-one", assessment_id) is True

    campaign = queue.campaign(campaign_id)
    assert campaign is not None
    assert campaign["status"] == "completed"
    assert campaign["completed_jobs"] == 1
    assert campaign["running_jobs"] == 0


def test_expired_job_is_requeued_and_exhausted_job_can_be_retried(database) -> None:
    queue = CampaignQueue(database)
    campaign_id = queue.create_campaign(
        [TargetInput(url="https://retry.example")],
        profile=ScanProfile.QUICK,
        max_attempts=1,
    )
    claimed = queue.claim("expired-worker", 300)
    assert claimed is not None
    with database.session() as session:
        job = session.get(ScanJob, claimed.id)
        job.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)

    assert queue.requeue_expired() == 1
    campaign = queue.campaign(campaign_id)
    assert campaign is not None
    assert campaign["status"] == "failed"
    assert campaign["failed_jobs"] == 1

    assert queue.retry_failed(campaign_id) == 1
    campaign = queue.campaign(campaign_id)
    assert campaign is not None
    assert campaign["status"] == "running"
    assert campaign["queued_jobs"] == 1


def test_campaign_stop_cancels_unclaimed_jobs_and_allows_owned_job_to_finish(
    database,
) -> None:
    queue = CampaignQueue(database)
    campaign_id = queue.create_campaign(
        [
            TargetInput(url="https://one.stop.example"),
            TargetInput(url="https://two.stop.example"),
            TargetInput(url="https://three.stop.example"),
        ],
        profile=ScanProfile.DEEP,
    )
    claimed = queue.claim("worker-one", 300)
    assert claimed is not None

    stopped = queue.stop(campaign_id)
    assert stopped == {
        "campaign_id": campaign_id,
        "status": "cancelled",
        "cancelled_jobs": 2,
        "running_jobs": 1,
        "completed_jobs": 0,
        "failed_jobs": 0,
    }
    assert queue.claim("worker-two", 300) is None
    assert [job["status"] for job in queue.jobs(campaign_id)].count("cancelled") == 2

    with database.session() as session:
        application = Application(
            name="Stopped campaign fixture",
            seed_url="https://one.stop.example/",
            normalized_origin="https://one.stop.example",
            scope={},
        )
        session.add(application)
        session.flush()
        assessment = Assessment(
            application_id=application.id,
            status="completed",
            profile="deep",
            configuration_snapshot={},
            tool_versions={},
        )
        session.add(assessment)
        session.flush()
        assessment_id = assessment.id
    assert queue.complete(claimed.id, "worker-one", assessment_id) is True

    campaign = queue.campaign(campaign_id)
    assert campaign is not None
    assert campaign["status"] == "cancelled"
    assert campaign["cancelled_jobs"] == 2
    assert campaign["completed_jobs"] == 1
    assert queue.stop(campaign_id)["cancelled_jobs"] == 2
    with pytest.raises(ValueError, match="cannot retry"):
        queue.retry_failed(campaign_id)


def test_running_job_failure_after_stop_is_cancelled_instead_of_requeued(database) -> None:
    queue = CampaignQueue(database)
    campaign_id = queue.create_campaign(
        [TargetInput(url="https://failure.stop.example")],
        profile=ScanProfile.QUICK,
    )
    claimed = queue.claim("worker-one", 300)
    assert claimed is not None
    queue.stop(campaign_id)

    assert queue.fail(claimed.id, "worker-one", "operator stopped campaign") is True
    campaign = queue.campaign(campaign_id)
    assert campaign is not None
    assert campaign["status"] == "cancelled"
    assert campaign["queued_jobs"] == 0
    assert campaign["cancelled_jobs"] == 1


def test_campaign_stop_cli_contract() -> None:
    args = parser().parse_args(["campaign", "stop", "campaign-id"])
    assert args.campaign_command == "stop"
    assert args.campaign_id == "campaign-id"


async def test_worker_processes_one_claimed_job(database, config, monkeypatch) -> None:
    class FakeEngine:
        def __init__(self, worker_database, worker_config) -> None:
            self.database = worker_database
            self.config = worker_config

        def prepare_assessment(self, target, requested_by_id=None):
            with self.database.session() as session:
                application = Application(
                    name="Worker fixture",
                    seed_url=target.url,
                    normalized_origin="https://worker.example",
                    scope={},
                )
                session.add(application)
                session.flush()
                assessment = Assessment(
                    application_id=application.id,
                    requested_by_id=requested_by_id,
                    status="running",
                    profile=self.config.profile.value,
                    started_at=datetime.now(UTC),
                    configuration_snapshot={},
                    tool_versions={},
                )
                session.add(assessment)
                session.flush()
                return application.id, assessment.id

        async def scan(self, target, *, prepared_assessment, **_kwargs):
            with self.database.session() as session:
                assessment = session.get(Assessment, prepared_assessment[1])
                assessment.status = "completed"
                assessment.completed_at = datetime.now(UTC)
            return prepared_assessment[1]

    monkeypatch.setattr("wraith_crawler.campaigns.ScanEngine", FakeEngine)
    queue = CampaignQueue(database)
    campaign_id = queue.create_campaign(
        [TargetInput(url="https://worker.example")], profile=ScanProfile.QUICK
    )

    processed = await CampaignWorker(database, config, worker_id="fixture-worker").run(once=True)

    assert processed == 1
    campaign = queue.campaign(campaign_id)
    assert campaign is not None
    assert campaign["status"] == "completed"
    assert queue.jobs(campaign_id)[0]["assessment_id"] is not None


async def test_batch_api_enqueues_instead_of_scanning_inline(database, config, admin) -> None:
    transport = httpx.ASGITransport(app=create_app(config, database))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post(
            "/api/v1/auth/login",
            json={"username": "administrator", "password": "StrongPassword123!"},
        )
        token = login.json()["session_token"]
        headers = {"Authorization": f"Bearer {token}"}
        response = await client.post(
            "/api/v1/scans/batch",
            headers=headers,
            json={
                "name": "API campaign",
                "profile": "discovery_only",
                "targets": [
                    {"url": "https://api-one.example"},
                    {"url": "https://api-two.example"},
                ],
            },
        )
        assert response.status_code == 202
        payload = response.json()
        assert payload["status"] == "queued"
        assert payload["total_jobs"] == 2
        status = await client.get(f"/api/v1/campaigns/{payload['id']}", headers=headers)
        assert status.status_code == 200
        assert status.json()["queued_jobs"] == 2
