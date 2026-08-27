from __future__ import annotations

import json
import re

import httpx
import respx

from wraith_crawler.config import ActiveValidationConfig, AppConfig, DatabaseConfig, MetabaseConfig
from wraith_crawler.domain import EndpointRecord, ParameterRecord, TargetInput
from wraith_crawler.enums import PluginState, ScanProfile, ValidationStatus
from wraith_crawler.inventory import SharedInventory
from wraith_crawler.mitre import finding_attack_mappings, technique_ids_for_capability
from wraith_crawler.plugins.base import HTTPResponseSnapshot, PluginContext
from wraith_crawler.plugins.builtins import (
    CRLFValidationPlugin,
    JWTValidationPlugin,
    SSRFValidationPlugin,
    SSTIValidationPlugin,
    TraversalCanaryValidationPlugin,
    XXEValidationPlugin,
)
from wraith_crawler.scope import ScopeManager


def active_context(
    *,
    endpoint: str = "https://example.com/search?q=original",
    parameter: str = "q",
    category: str | None = None,
    validation: ActiveValidationConfig | None = None,
) -> PluginContext:
    target = TargetInput(url="https://example.com/")
    config = AppConfig(
        environment="test",
        profile=ScanProfile.ACTIVE_SAFE,
        database=DatabaseConfig(url="sqlite+pysqlite:///:memory:"),
        metabase=MetabaseConfig(enabled=False),
        validation=validation or ActiveValidationConfig(),
    )
    context = PluginContext(
        "assessment",
        target,
        config,
        ScopeManager(target),
        SharedInventory(),
    )
    context.capabilities.update({"http_metadata", "parameter_candidates"})
    context.http_snapshots[target.url] = HTTPResponseSnapshot(
        url=target.url,
        status_code=200,
        headers={"content-type": "text/html"},
        body="<html>fixture</html>",
        elapsed_ms=1,
    )
    context.inventory.add_endpoint(
        EndpointRecord(
            url=endpoint,
            origin="https://example.com",
            path=httpx.URL(endpoint).path,
            method="GET",
            sources=["fixture"],
            parameters=[
                ParameterRecord(
                    name=parameter,
                    normalized_name=parameter,
                    location="query",
                    method="GET",
                    source="fixture",
                    risk_categories=[category] if category else [],
                )
            ],
        )
    )
    if category == "path":
        context.queues.path.append((endpoint, parameter))
    return context


@respx.mock
async def test_ssti_confirms_paired_arithmetic_without_code_execution() -> None:
    context = active_context()

    def render(request: httpx.Request) -> httpx.Response:
        value = request.url.params["q"]
        expression = re.fullmatch(r"\{\{([0-9]+)\*([0-9]+)\}\}", value)
        body = (
            f"result={int(expression.group(1)) * int(expression.group(2))}"
            if expression
            else "result=not-evaluated"
        )
        return httpx.Response(200, text=body)

    route = respx.get(re.compile(r"https://example\.com/search.*")).mock(
        side_effect=render
    )

    result = await SSTIValidationPlugin().run(context)

    assert route.call_count == 3
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.finding_type == "server_side_template_injection"
    assert finding.validation_status is ValidationStatus.CONFIRMED
    assert "command" not in str(finding.evidence[0].request).lower()


@respx.mock
async def test_ssti_does_not_confirm_plain_reflection() -> None:
    context = active_context()
    respx.get(re.compile(r"https://example\.com/search.*")).mock(
        side_effect=lambda request: httpx.Response(200, text=request.url.params["q"])
    )

    result = await SSTIValidationPlugin().run(context)

    assert result.findings == []


@respx.mock
async def test_crlf_confirms_only_exact_inert_response_header() -> None:
    context = active_context(
        endpoint="https://example.com/redirect?next=home", parameter="next"
    )
    observed: list[str] = []

    def response(request: httpx.Request) -> httpx.Response:
        value = request.url.params["next"]
        marker = re.search(r"\r\nX-Wraith-Probe: (wraith-[a-f0-9]+)", value)
        if marker:
            observed.append(marker.group(1))
        headers = {"X-Wraith-Probe": marker.group(1)} if marker else {}
        return httpx.Response(200, headers=headers, text="redirect fixture")

    route = respx.get(re.compile(r"https://example\.com/redirect.*")).mock(
        side_effect=response
    )

    result = await CRLFValidationPlugin().run(context)

    assert route.call_count == 2
    assert len(result.findings) == 1
    assert result.findings[0].finding_type == "http_response_splitting"
    assert observed[0] not in result.model_dump_json()


@respx.mock
async def test_xxe_confirms_exact_public_callback_and_redacts_secrets(monkeypatch) -> None:
    context = active_context(
        validation=ActiveValidationConfig(
            ssrf_callback_url="https://callback.example/events/{token}",
            ssrf_poll_url="https://callback.example/api/events/{token}",
            ssrf_poll_authorization="Bearer poll-secret",
            xxe_endpoint_url="https://example.com/xml/parse",
            xxe_body_template="<request><value>{wraith_entity}</value></request>",
            xxe_authorization="Bearer xml-secret",
        )
    )
    observed: set[str] = set()

    def parse_xml(request: httpx.Request) -> httpx.Response:
        match = re.search(rb"https://callback\.example/events/([^\"<]+)", request.content)
        assert match is not None
        observed.add(match.group(1).decode())
        assert request.headers["authorization"] == "Bearer xml-secret"
        return httpx.Response(202, text="parsed")

    def poll(request: httpx.Request) -> httpx.Response:
        token = request.url.path.rsplit("/", 1)[-1]
        assert request.headers["authorization"] == "Bearer poll-secret"
        return httpx.Response(200, json={"observed": token in observed, "token": token})

    respx.post("https://example.com/xml/parse").mock(side_effect=parse_xml)
    respx.get(re.compile(r"https://callback\.example/api/events/.*")).mock(
        side_effect=poll
    )

    async def public_url(_url: str) -> bool:
        return True

    monkeypatch.setattr(
        SSRFValidationPlugin, "_is_public_https_url", staticmethod(public_url)
    )

    result = await XXEValidationPlugin().run(context)

    assert len(result.findings) == 1
    assert result.findings[0].finding_type == "xml_external_entity"
    serialized = result.model_dump_json()
    assert "xml-secret" not in serialized
    assert "poll-secret" not in serialized
    assert next(iter(observed)) not in serialized


@respx.mock
async def test_xxe_rejects_poll_response_with_wrong_token(monkeypatch) -> None:
    context = active_context(
        validation=ActiveValidationConfig(
            ssrf_callback_url="https://callback.example/events/{token}",
            ssrf_poll_url="https://callback.example/api/events/{token}",
            ssrf_poll_attempts=1,
            ssrf_poll_interval_seconds=0,
            xxe_endpoint_url="https://example.com/xml/parse",
            xxe_body_template="<request>{wraith_entity}</request>",
        )
    )
    respx.post("https://example.com/xml/parse").mock(
        return_value=httpx.Response(202, text="parsed")
    )
    respx.get(re.compile(r"https://callback\.example/api/events/.*")).mock(
        return_value=httpx.Response(
            200, json={"observed": True, "token": "different-token"}
        )
    )

    async def public_url(_url: str) -> bool:
        return True

    monkeypatch.setattr(
        SSRFValidationPlugin, "_is_public_https_url", staticmethod(public_url)
    )

    result = await XXEValidationPlugin().run(context)

    assert result.findings == []


@respx.mock
async def test_traversal_confirms_only_operator_canary_and_redacts_fixture() -> None:
    canary_path = "../../fixtures/wraith-canary.txt"
    canary_token = "wraith-canary-7ff9a88c-test"
    context = active_context(
        endpoint="https://example.com/download?file=manual.pdf",
        parameter="file",
        category="path",
        validation=ActiveValidationConfig(
            traversal_canary_path=canary_path,
            traversal_canary_token=canary_token,
        ),
    )

    def download(request: httpx.Request) -> httpx.Response:
        value = request.url.params["file"]
        if value == canary_path:
            return httpx.Response(200, text=canary_token)
        if ".missing-" in value:
            return httpx.Response(404, text="not found")
        return httpx.Response(200, text="public manual")

    respx.get(re.compile(r"https://example\.com/download.*")).mock(
        side_effect=download
    )

    result = await TraversalCanaryValidationPlugin().run(context)

    assert len(result.findings) == 1
    assert result.findings[0].finding_type == "path_traversal"
    serialized = result.model_dump_json()
    assert canary_path not in serialized
    assert canary_token not in serialized


@respx.mock
async def test_traversal_rejects_token_present_in_every_control_response() -> None:
    canary_token = "wraith-canary-control-secret"
    context = active_context(
        endpoint="https://example.com/download?file=manual.pdf",
        parameter="file",
        category="path",
        validation=ActiveValidationConfig(
            traversal_canary_path="../../fixtures/wraith-canary.txt",
            traversal_canary_token=canary_token,
        ),
    )
    respx.get(re.compile(r"https://example\.com/download.*")).mock(
        return_value=httpx.Response(200, text=canary_token)
    )

    result = await TraversalCanaryValidationPlugin().run(context)

    assert result.findings == []


@respx.mock
async def test_jwt_confirms_unsigned_acceptance_with_invalid_signature_control() -> None:
    header = JWTValidationPlugin._encode_segment(b'{"alg":"HS256","typ":"JWT"}')
    payload = JWTValidationPlugin._encode_segment(b'{"sub":"dedicated-user"}')
    token = f"{header}.{payload}.c2lnbmF0dXJl"
    authorization = f"Bearer {token}"
    variants = JWTValidationPlugin._jwt_variants(authorization)
    assert variants is not None
    original, invalid, unsigned, _algorithm = variants
    context = active_context(
        validation=ActiveValidationConfig(
            jwt_read_only_url="https://example.com/api/me",
            jwt_authorization=authorization,
        )
    )

    def profile(request: httpx.Request) -> httpx.Response:
        supplied = request.headers["authorization"].split(" ", 1)[1]
        if supplied in {original, unsigned}:
            return httpx.Response(200, json={"account": "dedicated-user"})
        assert supplied == invalid
        return httpx.Response(401, json={"error": "invalid signature"})

    route = respx.get("https://example.com/api/me").mock(side_effect=profile)

    result = await JWTValidationPlugin().run(context)

    assert route.call_count == 3
    assert len(result.findings) == 1
    assert result.findings[0].finding_type == "jwt_unsigned_token_accepted"
    serialized = result.model_dump_json()
    assert token not in serialized
    assert "dedicated-user" not in serialized


@respx.mock
async def test_jwt_does_not_confirm_an_intentionally_public_endpoint() -> None:
    header = JWTValidationPlugin._encode_segment(b'{"alg":"HS256","typ":"JWT"}')
    payload = JWTValidationPlugin._encode_segment(b'{"sub":"dedicated-user"}')
    authorization = f"Bearer {header}.{payload}.c2lnbmF0dXJl"
    context = active_context(
        validation=ActiveValidationConfig(
            jwt_read_only_url="https://example.com/api/public",
            jwt_authorization=authorization,
        )
    )
    respx.get("https://example.com/api/public").mock(
        return_value=httpx.Response(200, json={"content": "public"})
    )

    result = await JWTValidationPlugin().run(context)

    assert result.findings == []


async def test_active_validators_are_not_applicable_without_proof_configuration() -> None:
    context = active_context()

    for plugin in (
        XXEValidationPlugin(),
        TraversalCanaryValidationPlugin(),
        JWTValidationPlugin(),
    ):
        result = await plugin.run(context)
        assert result.state is PluginState.NOT_APPLICABLE


def test_active_safe_profile_inherits_deep_plugins() -> None:
    context = active_context()
    assert SSTIValidationPlugin().applicable(context)

    class DeepOnly(SSTIValidationPlugin):
        profiles = frozenset({ScanProfile.DEEP})

    assert DeepOnly().applicable(context)


def test_active_validation_configuration_rejects_dangerous_fixtures() -> None:
    for values in (
        {"traversal_canary_path": "/etc/passwd"},
        {"traversal_canary_token": "too-short"},
        {
            "traversal_canary_path": "../../wraith-canary-token.txt",
            "traversal_canary_token": "wraith-canary-token",
        },
        {
            "xxe_body_template": (
                '<!DOCTYPE x [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
                "<x>{wraith_entity}</x>"
            )
        },
        {"xxe_endpoint_url": "http://example.com/xml"},
        {"jwt_read_only_url": "http://example.com/me"},
    ):
        try:
            ActiveValidationConfig(**values)
        except ValueError:
            continue
        raise AssertionError(f"dangerous validation fixture was accepted: {json.dumps(values)}")


def test_active_safe_findings_and_capabilities_map_to_mitre_attack() -> None:
    for finding_type in (
        "server_side_template_injection",
        "http_response_splitting",
        "xml_external_entity",
        "path_traversal",
        "jwt_unsigned_token_accepted",
    ):
        mappings = finding_attack_mappings(
            finding_type,
            confidence="confirmed",
            validation_status="confirmed",
        )
        assert any(
            mapping["technique_id"] == "T1190"
            and mapping["relationship"] == "observed_precondition"
            for mapping in mappings
        )
    for capability in (
        "server_template_evaluation",
        "response_header_injection",
        "external_entity_resolution",
        "file_access_boundary_bypass",
        "authentication_integrity_bypass",
    ):
        assert "T1190" in technique_ids_for_capability(capability)
