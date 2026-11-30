"""JSON written to stdout must be byte-for-byte parseable (no Rich wrapping/markup)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from nephilex.cli.main import app

runner = CliRunner()

_LONG = "a-really-long-package-name-that-would-be-soft-wrapped-by-rich-at-80-columns"


def _project(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    # The extras marker looks like Rich markup and the long name exceeds the
    # console width; either one used to corrupt the printed JSON.
    (tmp_path / "requirements.txt").write_text(
        f"{_LONG}==1.0.0\nrequests[security]==2.31.0\n", encoding="utf-8"
    )
    return tmp_path


def test_sbom_stdout_is_valid_json(tmp_path: Path) -> None:
    res = runner.invoke(app, ["sbom", str(_project(tmp_path))])
    assert res.exit_code == 0, res.output
    doc = json.loads(res.stdout)
    assert _LONG in json.dumps(doc)


def test_inventory_stdout_is_valid_json(tmp_path: Path) -> None:
    res = runner.invoke(app, ["inventory", str(_project(tmp_path)), "--quiet"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert _LONG in json.dumps(payload)


def test_scan_json_with_audience_and_table_keeps_stdout_parseable(tmp_path: Path) -> None:
    # --audience (posture panel) and -f table used to print Rich output onto the
    # same stdout as the JSON report.
    target = str(_project(tmp_path))
    for extra in (["--audience", "exec"], ["-f", "table"]):
        res = runner.invoke(
            app, ["scan", target, "-f", "json", "--no-ai", "--no-cache", "-q", *extra]
        )
        assert res.exit_code == 0, res.output
        payload = json.loads(res.stdout)
        assert "findings" in payload
        # Scan duration covers the whole run, not only post-processing.
        assert payload["project_summary"]["metrics"]["duration_ms"] >= 0


def test_scanners_flag_keeps_dependency_diff(tmp_path: Path) -> None:
    from nephilex.cli._common import build_config
    from nephilex.core.project import Project

    cfg = build_config(
        config=None,
        project=Project.from_path(_project(tmp_path)),
        scanners="secrets",
        exclude=None,
        ai_provider=None,
        ai_model=None,
        no_ai=True,
        attack_sim=False,
        patches=False,
        min_severity=None,
        fail_on=None,
        diff_ref="HEAD~1",
    )
    assert cfg.scanners == ["secrets", "dependency-diff"]
