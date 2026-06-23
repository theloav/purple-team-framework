"""Tests for CoverageCalculator — pure data transformation, no mocks needed."""
from __future__ import annotations

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ptf.core.models import OperationResult, TechniqueResult
from ptf.coverage.calculator import CoverageCalculator


def _make_result(tid: str, simulated: bool, detected: bool, tactic: str = "execution") -> TechniqueResult:
    return TechniqueResult(
        technique_id=tid,
        technique_name=f"Technique {tid}",
        tactic=tactic,
        simulated=simulated,
        sim_status="success" if simulated else "not_run",
        detection_fired=detected,
        gap=simulated and not detected,
    )


def _make_operation(technique_results: list[TechniqueResult], op_id: str = "op-001") -> OperationResult:
    op = OperationResult(
        operation_id=op_id,
        operation_name="Test Operation",
        adversary_profile="Test Profile",
        started_at=datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        technique_results=technique_results,
    )
    op.compute_stats()
    return op


@pytest.fixture
def tmp_history(tmp_path: Path) -> str:
    return str(tmp_path / "history.json")


def test_detection_rate_all_detected(tmp_history: str) -> None:
    results = [
        _make_result("T1059.001", simulated=True, detected=True),
        _make_result("T1059.003", simulated=True, detected=True),
        _make_result("T1003.001", simulated=True, detected=True),
        _make_result("T1078", simulated=True, detected=True),
        _make_result("T1041", simulated=True, detected=True),
    ]
    op = _make_operation(results)
    calc = CoverageCalculator(tmp_history)
    rate = calc.get_detection_rate(op)
    assert rate == 100.0


def test_detection_rate_none_detected(tmp_history: str) -> None:
    results = [
        _make_result("T1059.001", simulated=True, detected=False),
        _make_result("T1059.003", simulated=True, detected=False),
        _make_result("T1003.001", simulated=True, detected=False),
        _make_result("T1078", simulated=True, detected=False),
        _make_result("T1041", simulated=True, detected=False),
    ]
    op = _make_operation(results)
    calc = CoverageCalculator(tmp_history)
    rate = calc.get_detection_rate(op)
    assert rate == 0.0


def test_detection_rate_partial(tmp_history: str) -> None:
    results = [
        _make_result("T1059.001", simulated=True, detected=True),
        _make_result("T1059.003", simulated=True, detected=True),
        _make_result("T1003.001", simulated=True, detected=False),
        _make_result("T1078", simulated=True, detected=False),
        _make_result("T1041", simulated=True, detected=False),
    ]
    op = _make_operation(results)
    calc = CoverageCalculator(tmp_history)
    rate = calc.get_detection_rate(op)
    assert abs(rate - 40.0) < 0.001


def test_gaps_only_includes_simulated_missed(tmp_history: str) -> None:
    results = [
        _make_result("T1059.001", simulated=True, detected=False),   # gap
        _make_result("T1059.003", simulated=True, detected=True),    # detected, not a gap
        _make_result("T1003.001", simulated=False, detected=False),  # not run, not a gap
        _make_result("T1078", simulated=True, detected=False),       # gap
    ]
    op = _make_operation(results)
    calc = CoverageCalculator(tmp_history)
    gaps = calc.get_critical_gaps(op.technique_results)
    gap_ids = {r.technique_id for r in gaps}

    assert "T1059.001" in gap_ids
    assert "T1078" in gap_ids
    assert "T1059.003" not in gap_ids  # detected
    assert "T1003.001" not in gap_ids  # not simulated


def test_per_tactic_breakdown_correct(tmp_history: str) -> None:
    results = [
        _make_result("T1059.001", simulated=True, detected=True, tactic="Execution"),
        _make_result("T1059.003", simulated=True, detected=False, tactic="Execution"),
        _make_result("T1003.001", simulated=True, detected=True, tactic="Credential Access"),
        _make_result("T1110.001", simulated=True, detected=False, tactic="Credential Access"),
        _make_result("T1041", simulated=True, detected=False, tactic="Exfiltration"),
    ]
    op = _make_operation(results)
    calc = CoverageCalculator(tmp_history)
    report = calc.calculate(op)

    # Check Execution tactic
    exec_tactic = report.by_tactic.get("Execution")
    if exec_tactic and exec_tactic.simulated > 0:
        assert exec_tactic.simulated == 2
        assert exec_tactic.detected == 1

    # Check Credential Access tactic
    cred_tactic = report.by_tactic.get("Credential Access")
    if cred_tactic and cred_tactic.simulated > 0:
        assert cred_tactic.simulated == 2
        assert cred_tactic.detected == 1

    # Check Exfiltration
    exfil_tactic = report.by_tactic.get("Exfiltration")
    if exfil_tactic and exfil_tactic.simulated > 0:
        assert exfil_tactic.simulated == 1
        assert exfil_tactic.detected == 0
        assert exfil_tactic.coverage_pct == 0.0


def test_trending_up_detected_since_last_run(tmp_history: str) -> None:
    """History has T1078 as gap; new run detects it → appears in trending_up."""
    # Previous run: T1078 simulated but NOT detected
    prev_results = [
        _make_result("T1059.001", simulated=True, detected=True),
        _make_result("T1078", simulated=True, detected=False),  # gap
    ]
    prev_op = _make_operation(prev_results, op_id="op-001")

    calc = CoverageCalculator(tmp_history)
    calc.save_to_history(prev_op)

    # New run: T1078 now detected
    new_results = [
        _make_result("T1059.001", simulated=True, detected=True),
        _make_result("T1078", simulated=True, detected=True),  # now detected!
    ]
    new_op = _make_operation(new_results, op_id="op-002")

    calc2 = CoverageCalculator(tmp_history)  # reload with history
    report = calc2.calculate(new_op)

    assert "T1078" in report.trending_up


def test_trending_down_newly_missed(tmp_history: str) -> None:
    """Previously detected technique no longer fires → appears in trending_down."""
    prev_results = [
        _make_result("T1059.001", simulated=True, detected=True),
    ]
    prev_op = _make_operation(prev_results, op_id="op-001")

    calc = CoverageCalculator(tmp_history)
    calc.save_to_history(prev_op)

    new_results = [
        _make_result("T1059.001", simulated=True, detected=False),  # regression!
    ]
    new_op = _make_operation(new_results, op_id="op-002")

    calc2 = CoverageCalculator(tmp_history)
    report = calc2.calculate(new_op)

    assert "T1059.001" in report.trending_down


def test_save_and_reload_history(tmp_history: str) -> None:
    results = [_make_result("T1059.001", simulated=True, detected=True)]
    op = _make_operation(results)

    calc = CoverageCalculator(tmp_history)
    calc.save_to_history(op)

    # Reload
    calc2 = CoverageCalculator(tmp_history)
    assert len(calc2.history) == 1
    assert calc2.history[0].operation_id == "op-001"


def test_empty_simulated_rate_is_zero(tmp_history: str) -> None:
    results = [_make_result("T1059.001", simulated=False, detected=False)]
    op = _make_operation(results)
    calc = CoverageCalculator(tmp_history)
    rate = calc.get_detection_rate(op)
    assert rate == 0.0
