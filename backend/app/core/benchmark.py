"""Reproducible benchmarking runner for FinTech vulnerability detection and repair."""

from __future__ import annotations

import subprocess
import sys
import time

from .benchmark_dataset import BENCHMARK_DATASET, BenchmarkCase
from .parser import inspect_source
from .repair import UnsupportedRepair, preview_available_repairs
from .verification import RepairValidationError


def _run_isolated_functional_test(repaired_source: str, test_code: str) -> bool:
    """Execute a synthetic benchmark test in an isolated Python (-I) subprocess."""
    script = f"{repaired_source}\n\n{test_code}\n"
    try:
        completed = subprocess.run(
            [sys.executable, "-I", "-c", script],
            capture_output=True,
            text=True,
            timeout=3,
            env={"PATH": ""},
            check=False,
        )
        return completed.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def run_benchmark() -> dict:
    """Run the full labelled FinTech benchmark and return measured metrics."""
    tp = fp = tn = fn = 0
    repair_attempted = 0
    repair_succeeded = 0
    func_tested = 0
    func_passed = 0

    analysis_times_ms: list[float] = []
    repair_times_ms: list[float] = []
    cases_out: list[dict] = []

    for case in BENCHMARK_DATASET:
        t0 = time.perf_counter()
        result = inspect_source(case.source, mode="fintech")
        analysis_ms = (time.perf_counter() - t0) * 1000.0
        analysis_times_ms.append(analysis_ms)

        detected_ids = [f["id"] for f in result["findings"]]
        expected_set = set(case.expected_rule_ids)
        detected_set = set(detected_ids)

        if expected_set:
            if expected_set <= detected_set:
                tp += 1
                outcome = "TP"
            else:
                fn += 1
                outcome = "FN"
            extra = detected_set - expected_set
            if extra:
                fp += len(extra)
        else:
            if not detected_set:
                tn += 1
                outcome = "TN"
            else:
                fp += 1
                outcome = "FP"

        repair_status = "not_applicable"
        functional_ok: bool | None = None
        repair_ms: float | None = None

        if case.repairable:
            repair_attempted += 1
            r0 = time.perf_counter()
            try:
                patch = preview_available_repairs(case.source, mode="fintech")
                repair_ms = (time.perf_counter() - r0) * 1000.0
                repair_times_ms.append(repair_ms)
                if patch["checks"]["syntax"] and patch["checks"]["compilation"] and patch["checks"]["rescan"]:
                    repair_succeeded += 1
                    repair_status = "repaired_and_verified"
                    if case.functional_test:
                        func_tested += 1
                        functional_ok = _run_isolated_functional_test(patch["source"], case.functional_test)
                        if functional_ok:
                            func_passed += 1
                else:
                    repair_status = "verification_failed"
            except (UnsupportedRepair, RepairValidationError):
                repair_ms = (time.perf_counter() - r0) * 1000.0
                repair_times_ms.append(repair_ms)
                repair_status = "repair_failed"

        cases_out.append({
            "id": case.id,
            "category": case.category,
            "description": case.description,
            "expected": list(case.expected_rule_ids),
            "detected": detected_ids,
            "outcome": outcome,
            "analysis_ms": round(analysis_ms, 3),
            "repair_status": repair_status,
            "repair_ms": round(repair_ms, 3) if repair_ms is not None else None,
            "functional_correct": functional_ok,
        })

    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    repair_rate = repair_succeeded / repair_attempted if repair_attempted else 0.0
    func_rate = func_passed / func_tested if func_tested else 0.0

    return {
        "dataset_size": len(BENCHMARK_DATASET),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "metrics": {
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "repair_success_rate": round(repair_rate, 4),
            "functional_correctness_rate": round(func_rate, 4),
            "avg_analysis_ms": round(sum(analysis_times_ms) / len(analysis_times_ms), 3),
            "avg_repair_ms": round(sum(repair_times_ms) / len(repair_times_ms), 3) if repair_times_ms else 0.0,
        },
        "counts": {
            "repair_attempted": repair_attempted,
            "repair_succeeded": repair_succeeded,
            "functional_tested": func_tested,
            "functional_passed": func_passed,
        },
        "cases": cases_out,
    }
