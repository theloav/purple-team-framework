"""Tests for NavigatorExporter — validates ATT&CK Navigator layer JSON output."""
from __future__ import annotations

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ptf.core.models import CoverageReport, OperationResult, TacticCoverage, TechniqueResult
from ptf.coverage.calculator import ATTCK_MATRIX
from ptf.coverage.navigator_export import NavigatorExporter, _COLOR_DETECTED, _COLOR_MISSED, _COLOR_NOT_SIMULATED


def _make_result(tid: str, simulated: bool, detected: bool, tactic: str = "Execution") -> TechniqueResult:
    return TechniqueResult(
        technique_id=tid,
        technique_name=f"Technique {tid}",
        tactic=tactic,
        simulated=simulated,
        sim_status="success" if simulated else "not_run",
        detection_fired=detected,
        alert_name="Test Rule" if detected else None,
        gap=simulated and not detected,
    )


def _make_report(technique_results: list[TechniqueResult]) -> CoverageReport:
    op = OperationResult(
        operation_id="op-test",
        operation_name="Test Op",
        adversary_profile="Test Profile",
        started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        technique_results=technique_results,
    )
    op.compute_stats()
    return CoverageReport(
        generated_at=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        operation_results=[op],
        overall_coverage_pct=op.detection_rate_pct,
        by_tactic={},
        critical_gaps=[],
        trending_up=[],
        trending_down=[],
    )


@pytest.fixture
def exporter() -> NavigatorExporter:
    return NavigatorExporter()


@pytest.fixture
def output_path(tmp_path: Path) -> str:
    return str(tmp_path / "navigator_test.json")


def test_detected_technique_is_green(exporter: NavigatorExporter, output_path: str) -> None:
    report = _make_report([_make_result("T1059.001", simulated=True, detected=True)])
    exporter.export(report, output_path)

    layer = json.loads(Path(output_path).read_text())
    techniques = layer["techniques"]
    t1059 = next((t for t in techniques if t["techniqueID"] == "T1059.001"), None)

    assert t1059 is not None
    assert t1059["color"] == _COLOR_DETECTED
    assert t1059["score"] == 100


def test_missed_technique_is_red(exporter: NavigatorExporter, output_path: str) -> None:
    report = _make_report([_make_result("T1059.001", simulated=True, detected=False)])
    exporter.export(report, output_path)

    layer = json.loads(Path(output_path).read_text())
    techniques = layer["techniques"]
    t1059 = next((t for t in techniques if t["techniqueID"] == "T1059.001"), None)

    assert t1059 is not None
    assert t1059["color"] == _COLOR_MISSED


def test_not_simulated_is_gray(exporter: NavigatorExporter, output_path: str) -> None:
    report = _make_report([_make_result("T1059.001", simulated=False, detected=False)])
    exporter.export(report, output_path)

    layer = json.loads(Path(output_path).read_text())
    techniques = layer["techniques"]
    t1059 = next((t for t in techniques if t["techniqueID"] == "T1059.001"), None)

    assert t1059 is not None
    assert t1059["color"] == _COLOR_NOT_SIMULATED or t1059["score"] == 0


def test_layer_json_valid_structure(exporter: NavigatorExporter, output_path: str) -> None:
    report = _make_report([])
    exporter.export(report, output_path)

    layer = json.loads(Path(output_path).read_text())

    # Required top-level keys per ATT&CK Navigator spec
    assert "name" in layer
    assert "versions" in layer
    assert "domain" in layer
    assert "techniques" in layer
    assert isinstance(layer["techniques"], list)
    assert layer["domain"] == "enterprise-attack"
    assert "attack" in layer["versions"]
    assert "navigator" in layer["versions"]


def test_all_attck_techniques_present(exporter: NavigatorExporter, output_path: str) -> None:
    """Layer must contain an entry for every technique in ATTCK_MATRIX."""
    report = _make_report([])
    exporter.export(report, output_path)

    layer = json.loads(Path(output_path).read_text())
    layer_ids = {t["techniqueID"] for t in layer["techniques"]}

    for tid in ATTCK_MATRIX:
        assert tid in layer_ids, f"Technique {tid} missing from Navigator layer"


def test_detected_comment_includes_rule_name(exporter: NavigatorExporter, output_path: str) -> None:
    result = TechniqueResult(
        technique_id="T1003.001",
        technique_name="LSASS Memory",
        tactic="Credential Access",
        simulated=True,
        sim_status="success",
        detection_fired=True,
        alert_name="LSASS Memory Dump Detected",
        gap=False,
    )
    report = _make_report([result])
    exporter.export(report, output_path)

    layer = json.loads(Path(output_path).read_text())
    techniques = layer["techniques"]
    t1003 = next((t for t in techniques if t["techniqueID"] == "T1003.001"), None)

    assert t1003 is not None
    assert "LSASS Memory Dump Detected" in t1003["comment"]


def test_metadata_includes_coverage_pct(exporter: NavigatorExporter, output_path: str) -> None:
    results = [
        _make_result("T1059.001", simulated=True, detected=True),
        _make_result("T1003.001", simulated=True, detected=False),
    ]
    report = _make_report(results)
    report.overall_coverage_pct = 50.0
    exporter.export(report, output_path)

    layer = json.loads(Path(output_path).read_text())
    meta = {m["name"]: m["value"] for m in layer.get("metadata", [])}
    assert "overall_coverage_pct" in meta
    assert "50" in meta["overall_coverage_pct"]
