from __future__ import annotations

import argparse
import asyncio
import getpass
import hashlib
import json
import os
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config as AlembicConfig
from pydantic import SecretStr

from .api import create_app
from .artex import ArtexError, ArtexService
from .campaigns import CampaignQueue, CampaignWorker
from .capacity import worker_capacity_plan
from .config import AppConfig, load_config
from .coverage import coverage_matrix
from .doctor import Doctor
from .domain import TargetInput
from .engine import ScanEngine
from .enums import RoleName, ScanProfile
from .logging import configure_logging
from .mcp_bridge import MCPBridgeError, MCPBridgeService
from .persistence.database import Database
from .persistence.models import Report
from .reporting import ExcelReportGenerator, PDFReportGenerator
from .services.auth import AuthService


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="wraith-crawler", description="Evidence-first external web security assessment")
    root.add_argument(
        "-u",
        "--url",
        action="append",
        help="Authorized target URL or bare host[:port]; may be repeated",
    )
    root.add_argument("-f", "--file", help="File containing authorized URLs or bare hosts")
    root.add_argument("--config", help="YAML configuration file")
    root.add_argument("--database-url", help="Explicit SQLAlchemy database URL (prefer an environment secret)")
    root.add_argument("--plugin", action="append", help="Run only the named plugin; may be repeated")
    root.add_argument("--exclude-plugin", action="append", default=[], help="Disable a plugin; may be repeated")
    root.add_argument("--profile", choices=[profile.value for profile in ScanProfile])
    root.add_argument("--llm", action="store_true", help="Enable configured optional LLM enrichment")
    root.add_argument("--llm-model")
    root.add_argument("--environment", choices=["production", "staging", "development", "test"])
    root.add_argument("--output", default="output", help="Report output directory")
    root.add_argument("--verbose", action="store_true")
    root.add_argument(
        "--enqueue",
        action="store_true",
        help="Create a durable campaign instead of scanning all targets in this process",
    )
    root.add_argument("--campaign-name", help="Optional label for an enqueued campaign")
    sub = root.add_subparsers(dest="command")
    doctor = sub.add_parser("doctor", help="Validate database, migrations, views, tools, and Metabase")
    doctor.add_argument("--json", action="store_true")
    serve = sub.add_parser("serve", help="Run the REST API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    admin = sub.add_parser("admin", help="Application administrator management")
    admin_sub = admin.add_subparsers(dest="admin_command", required=True)
    create = admin_sub.add_parser("create", help="Create an application user")
    create.add_argument("--username")
    create.add_argument("--password-stdin", action="store_true")
    create.add_argument("--role", action="append", choices=[role.value for role in RoleName])
    report = sub.add_parser("report", help="Generate reports from a persisted assessment")
    report.add_argument("assessment_id")
    report.add_argument("--format", choices=["pdf", "xlsx", "both"], default="both")
    report.add_argument(
        "--output",
        default=argparse.SUPPRESS,
        help="Report output directory (accepted before or after the report subcommand)",
    )
    sub.add_parser("coverage", help="Print the machine-readable OWASP coverage matrix")
    sub.add_parser("migrate", help="Run Alembic migrations")
    worker = sub.add_parser("worker", help="Process durable campaign jobs")
    worker.add_argument("--worker-id")
    worker.add_argument("--once", action="store_true", help="Claim at most one available job")
    worker.add_argument("--max-jobs", type=int, help="Exit after processing this many jobs")
    campaign = sub.add_parser("campaign", help="Inspect and retry durable campaigns")
    campaign_sub = campaign.add_subparsers(dest="campaign_command", required=True)
    campaign_list = campaign_sub.add_parser("list")
    campaign_list.add_argument("--limit", type=int, default=100)
    campaign_status = campaign_sub.add_parser("status")
    campaign_status.add_argument("campaign_id")
    campaign_jobs = campaign_sub.add_parser("jobs")
    campaign_jobs.add_argument("campaign_id")
    campaign_jobs.add_argument("--limit", type=int, default=100)
    campaign_jobs.add_argument("--offset", type=int, default=0)
    campaign_retry = campaign_sub.add_parser("retry")
    campaign_retry.add_argument("campaign_id")
    campaign_stop = campaign_sub.add_parser(
        "stop", help="Stop new work and cancel unclaimed jobs"
    )
    campaign_stop.add_argument("campaign_id")
    workers = sub.add_parser("workers", help="Plan safe campaign-worker capacity")
    workers_sub = workers.add_subparsers(dest="workers_command", required=True)
    workers_plan = workers_sub.add_parser("plan", help="Calculate a conservative host limit")
    workers_plan.add_argument("--requested", type=int, help="Worker count to evaluate")
    workers_plan.add_argument("--targets", type=int, help="Input target count")
    workers_plan.add_argument(
        "--schemeless",
        action="store_true",
        help="Account for bare targets expanding to HTTPS and HTTP jobs",
    )
    workers_plan.add_argument("--json", action="store_true")
    artex = sub.add_parser("artex", help="Promote completed Wraith assessments to ARTEX")
    artex_sub = artex.add_subparsers(dest="artex_command", required=True)
    artex_sub.add_parser("check", help="Check ARTEX health and authentication")
    artex_sub.add_parser("list", help="List local ARTEX handoff records")
    artex_promote = artex_sub.add_parser("promote", help="Create a scoped ARTEX task")
    artex_promote.add_argument("assessment_id")
    artex_promote.add_argument("--objective")
    artex_status = artex_sub.add_parser("status", help="Synchronize task status and findings")
    artex_status.add_argument("assessment_id")
    mcp = sub.add_parser("mcp", help="Use allowlisted tools on a configured MCP server")
    mcp_sub = mcp.add_subparsers(dest="mcp_command", required=True)
    mcp_check = mcp_sub.add_parser("check", help="Check configured MCP server tool contracts")
    mcp_check.add_argument("--server")
    mcp_tools = mcp_sub.add_parser("tools", help="List allowlisted tools advertised by a server")
    mcp_tools.add_argument("server")
    mcp_run = mcp_sub.add_parser("run", help="Run one allowlisted tool for one assessment")
    mcp_run.add_argument("assessment_id")
    mcp_run.add_argument("server")
    mcp_run.add_argument("tool")
    mcp_run.add_argument(
        "--confirm-authorized",
        action="store_true",
        help="Confirm authorization for this exact assessment target",
    )
    mcp_history = mcp_sub.add_parser("history", help="List recorded MCP invocations")
    mcp_history.add_argument("--assessment-id")
    mcp_history.add_argument("--limit", type=int, default=100)
    return root


def build_config(args: argparse.Namespace) -> AppConfig:
    config = load_config(args.config)
    updates: dict[str, Any] = {}
    if args.database_url:
        updates["database"] = config.database.model_copy(update={"url": SecretStr(args.database_url)})
    if args.profile:
        updates["profile"] = ScanProfile(args.profile)
    if args.environment:
        updates["environment"] = args.environment
    if args.llm:
        updates["llm"] = config.llm.model_copy(update={"enabled": True, "model": args.llm_model or config.llm.model})
    return config.model_copy(update=updates)


def load_targets(urls: list[str] | None, file_path: str | None) -> list[TargetInput]:
    raw = list(urls or [])
    if file_path:
        path = Path(file_path)
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except PermissionError as exc:
            raise PermissionError(
                f"target file {path} is not readable by the account running Wraith Crawler; "
                "the system launcher runs as wraith-crawler"
            ) from exc
        for line in lines:
            value = line.strip()
            if value and not value.startswith("#"):
                raw.append(value)
    return list(_normalize_targets(raw))


def iter_targets(urls: list[str] | None, file_path: str | None) -> Iterator[TargetInput]:
    """Stream target input so large campaigns do not live in process memory."""

    def values() -> Iterator[str]:
        yield from urls or []
        if not file_path:
            return
        path = Path(file_path)
        try:
            with path.open(encoding="utf-8") as handle:
                for line in handle:
                    value = line.strip()
                    if value and not value.startswith("#"):
                        yield value
        except PermissionError as exc:
            raise PermissionError(
                f"target file {path} is not readable by the account running Wraith Crawler; "
                "the system launcher runs as wraith-crawler"
            ) from exc

    yield from _normalize_targets(values())


def _normalize_targets(values: Iterable[str]) -> Iterator[TargetInput]:
    seen: set[str] = set()
    for value in values:
        value = value.strip()
        candidates = (value,) if "://" in value else (f"https://{value}", f"http://{value}")
        for candidate in candidates:
            target = TargetInput(url=candidate)
            if target.url not in seen:
                seen.add(target.url)
                yield target


def run_migrations(database_url: str) -> None:
    previous = os.environ.get("WRAITH_DATABASE_URL")
    os.environ["WRAITH_DATABASE_URL"] = database_url
    try:
        command.upgrade(AlembicConfig("alembic.ini"), "head")
    finally:
        if previous is None:
            os.environ.pop("WRAITH_DATABASE_URL", None)
        else:
            os.environ["WRAITH_DATABASE_URL"] = previous


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        config = build_config(args)
        configure_logging("DEBUG" if args.verbose else config.log_level)
    except (ValueError, FileNotFoundError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    if args.command == "coverage":
        print(json.dumps(coverage_matrix(), indent=2))
        return 0
    if args.command == "workers":
        if args.workers_command != "plan":
            return 2
        if args.requested is not None and not 1 <= args.requested <= 64:
            parser().error("--requested must be between 1 and 64")
        if args.targets is not None and args.targets < 1:
            parser().error("--targets must be greater than zero")
        plan = worker_capacity_plan(
            config,
            requested_workers=args.requested,
            targets=args.targets,
            schemeless=args.schemeless,
        )
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            print(
                f"Requested workers: {plan['requested_workers']}\n"
                f"Conservative host limit: {plan['safe_worker_limit']}\n"
                f"Recommended now: {plan['recommended_workers']}\n"
                f"Binding constraints: {', '.join(plan['binding_constraints']) or 'none'}"
            )
            campaign = plan["campaign"]
            if campaign["estimated_jobs"] is not None:
                print(
                    f"Estimated jobs: {campaign['estimated_jobs']}\n"
                    f"Estimated worker waves: {campaign['estimated_worker_waves']}"
                )
            for warning in plan["warnings"]:
                print(f"WARNING: {warning}")
        return 0 if plan["within_safe_limit"] else 1
    try:
        database_url = config.database.sqlalchemy_url()
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        if "database password or WRAITH_DATABASE_URL" in str(exc):
            print(
                "Installed systems must use the managed launcher: "
                "sudo /usr/local/bin/wraith-crawler ...; if that still fails, "
                "the installer did not create /etc/wraith-crawler/runtime.env.",
                file=sys.stderr,
            )
        return 2

    if args.command == "migrate":
        run_migrations(database_url)
        print("Migrations completed")
        return 0
    worker_process = args.command == "worker"
    database = Database(
        database_url,
        pool_size=(
            config.queue.worker_database_pool_size
            if worker_process
            else config.database.pool_size
        ),
        pool_timeout=config.database.pool_timeout,
        max_overflow=(
            config.queue.worker_database_max_overflow if worker_process else None
        ),
    )
    if args.command == "doctor":
        checks = Doctor(database, config).run()
        if args.json:
            print(json.dumps(Doctor.as_dicts(checks), indent=2))
        else:
            for check in checks:
                print(f"{check.status.upper():8} {check.name:20} {check.message}")
        return 0 if Doctor(database, config).healthy(checks) else 1
    if args.command == "admin":
        return _admin_command(args, database, config)
    if args.command == "report":
        return _report_command(args, database)
    if args.command == "serve":
        import uvicorn

        app = create_app(config, database)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0
    if args.command == "worker":
        if args.max_jobs is not None and args.max_jobs < 1:
            parser().error("--max-jobs must be greater than zero")
        worker = CampaignWorker(database, config, worker_id=args.worker_id)
        asyncio.run(worker.run(once=args.once, max_jobs=args.max_jobs))
        return 0
    if args.command == "campaign":
        return _campaign_command(args, database)
    if args.command == "artex":
        return _artex_command(args, database, config)
    if args.command == "mcp":
        return _mcp_command(args, database, config)

    if not args.url and not args.file:
        parser().error("provide --url or --file, or use a subcommand")
    if args.enqueue:
        try:
            ScanEngine(database, config).registry.select(args.plugin, args.exclude_plugin)
            campaign_id = CampaignQueue(database).create_campaign(
                iter_targets(args.url, args.file),
                profile=config.profile,
                include_plugins=args.plugin,
                exclude_plugins=args.exclude_plugin,
                name=args.campaign_name,
                max_attempts=config.queue.max_attempts,
                chunk_size=config.queue.ingestion_chunk_size,
            )
        except (ValueError, OSError) as exc:
            print(f"Target input error: {exc}", file=sys.stderr)
            return 2
        campaign = CampaignQueue(database).campaign(campaign_id)
        print(
            f"QUEUED campaign {campaign_id}: {campaign['total_jobs'] if campaign else 0} target jobs"
        )
        return 0
    try:
        targets = load_targets(args.url, args.file)
    except (ValueError, OSError) as exc:
        print(f"Target input error: {exc}", file=sys.stderr)
        return 2
    if len(targets) > config.queue.inline_target_limit:
        print(
            f"Target input expands to {len(targets)} scans, exceeding the safe inline limit "
            f"of {config.queue.inline_target_limit}. Rerun with --enqueue.",
            file=sys.stderr,
        )
        return 2
    engine = ScanEngine(database, config)
    results = asyncio.run(
        engine.scan_batch(
            targets,
            include_plugins=args.plugin,
            exclude_plugins=args.exclude_plugin,
        )
    )
    failures = 0
    for target, result in results.items():
        if isinstance(result, Exception):
            failures += 1
            print(f"FAILED {target}: {type(result).__name__}: {result}")
        else:
            print(f"COMPLETED {target}: assessment {result}")
    return 1 if failures == len(results) else 0


def _campaign_command(args: argparse.Namespace, database: Database) -> int:
    queue = CampaignQueue(database)
    if args.campaign_command == "list":
        print(json.dumps(queue.campaigns(limit=max(1, min(args.limit, 1000))), indent=2))
        return 0
    if args.campaign_command == "status":
        campaign = queue.campaign(args.campaign_id)
        if campaign is None:
            print(f"Campaign not found: {args.campaign_id}", file=sys.stderr)
            return 1
        print(json.dumps(campaign, indent=2))
        return 0
    if args.campaign_command == "jobs":
        print(
            json.dumps(
                queue.jobs(
                    args.campaign_id,
                    limit=max(1, min(args.limit, 1000)),
                    offset=max(0, args.offset),
                ),
                indent=2,
            )
        )
        return 0
    if args.campaign_command == "retry":
        try:
            count = queue.retry_failed(args.campaign_id)
        except (LookupError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(f"Requeued {count} failed job(s) in campaign {args.campaign_id}")
        return 0
    if args.campaign_command == "stop":
        try:
            result = queue.stop(args.campaign_id)
        except (LookupError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(
            f"Stopped campaign {args.campaign_id}: "
            f"{result['cancelled_jobs']} unclaimed job(s) cancelled; "
            f"{result['running_jobs']} running job(s) will finish"
        )
        return 0
    return 2


def _artex_command(args: argparse.Namespace, database: Database, config: AppConfig) -> int:
    service = ArtexService(database, config)
    try:
        if args.artex_command == "check":
            result = asyncio.run(service.check())
        elif args.artex_command == "list":
            result = service.tasks()
        elif args.artex_command == "promote":
            result = asyncio.run(service.promote(args.assessment_id, args.objective))
        elif args.artex_command == "status":
            result = asyncio.run(service.sync(args.assessment_id))
        else:
            return 2
    except ArtexError as exc:
        print(f"ARTEX error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


def _mcp_command(args: argparse.Namespace, database: Database, config: AppConfig) -> int:
    service = MCPBridgeService(database, config)
    try:
        if args.mcp_command == "check":
            result = asyncio.run(service.check(args.server))
        elif args.mcp_command == "tools":
            result = asyncio.run(service.tools(args.server))
        elif args.mcp_command == "run":
            result = asyncio.run(
                service.invoke(
                    args.assessment_id,
                    args.server,
                    args.tool,
                    confirmed_authorized=args.confirm_authorized,
                )
            )
        elif args.mcp_command == "history":
            result = service.history(args.assessment_id, args.limit)
        else:
            return 2
    except MCPBridgeError as exc:
        print(f"MCP error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


def _admin_command(args: argparse.Namespace, database: Database, config: AppConfig) -> int:
    username = args.username or input("Administrator username: ").strip()
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Administrator password: ")
        confirmation = getpass.getpass("Confirm administrator password: ")
        if password != confirmation:
            print("Passwords do not match", file=sys.stderr)
            return 2
    auth = AuthService(config.session_ttl_minutes)
    try:
        with database.session() as session:
            selected_roles = args.role or [RoleName.ADMIN.value]
            user = auth.create_user(session, username, password, [RoleName(role) for role in selected_roles])
            print(f"Created application user {user.username} ({user.id})")
    except ValueError as exc:
        print(f"Unable to create user: {exc}", file=sys.stderr)
        return 2
    return 0


def _report_command(args: argparse.Namespace, database: Database) -> int:
    output_dir = Path(args.output).resolve()
    formats = ("pdf", "xlsx") if args.format == "both" else (args.format,)
    with database.session() as session:
        for report_format in formats:
            path = output_dir / f"wraith-{args.assessment_id}.{report_format}"
            generator = PDFReportGenerator() if report_format == "pdf" else ExcelReportGenerator()
            generator.generate(session, args.assessment_id, path)
            report = Report(
                assessment_id=args.assessment_id,
                report_type=report_format,
                path=str(path),
                sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                size_bytes=path.stat().st_size,
            )
            session.add(report)
            print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
