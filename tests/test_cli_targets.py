from __future__ import annotations

from pathlib import Path

import pytest

from wraith_crawler.cli import load_targets, parser


def test_bare_host_and_port_expand_to_https_and_http() -> None:
    targets = load_targets(["ac5603.customervoice360.com:443"], None)

    assert [target.url for target in targets] == [
        "https://ac5603.customervoice360.com/",
        "http://ac5603.customervoice360.com:443/",
    ]


def test_target_file_mixes_bare_and_explicit_urls_without_duplicates(
    tmp_path: Path,
) -> None:
    target_file = tmp_path / "urls.txt"
    target_file.write_text(
        "\n".join(
            (
                "# authorized targets",
                "example.com/app",
                "https://example.com/app",
                "http://other.example:8080/path",
            )
        )
    )

    targets = load_targets(None, str(target_file))

    assert [target.url for target in targets] == [
        "https://example.com/app",
        "http://example.com/app",
        "http://other.example:8080/path",
    ]


def test_explicit_unsupported_scheme_is_still_rejected() -> None:
    with pytest.raises(ValueError, match="absolute http:// or https://"):
        load_targets(["ftp://example.com"], None)


def test_target_file_permission_error_explains_launcher_account(monkeypatch) -> None:
    def deny_read(_path: Path, **_kwargs: object) -> str:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "read_text", deny_read)

    with pytest.raises(PermissionError, match="system launcher runs as wraith-crawler"):
        load_targets(None, "/restricted/urls.txt")


def test_cli_accepts_explicit_active_safe_profile() -> None:
    args = parser().parse_args(
        ["--url", "https://example.com", "--profile", "active_safe"]
    )
    assert args.profile == "active_safe"
