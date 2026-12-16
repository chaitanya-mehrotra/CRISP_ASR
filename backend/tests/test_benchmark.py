from fastapi.testclient import TestClient

from app.core.benchmark import run_benchmark
from app.main import app


client = TestClient(app)


def test_benchmark_runs_and_reports_valid_metrics():
    report = run_benchmark()
    assert report["dataset_size"] >= 20
    metrics = report["metrics"]
    for key in ("accuracy", "precision", "recall", "f1_score", "false_positive_rate", "repair_success_rate", "functional_correctness_rate"):
        assert 0.0 <= metrics[key] <= 1.0
    assert metrics["avg_analysis_ms"] > 0
    assert metrics["avg_repair_ms"] > 0
    assert report["counts"]["functional_tested"] >= 8
    assert report["counts"]["functional_passed"] == report["counts"]["functional_tested"]


def test_benchmark_api_endpoint():
    resp = client.get("/api/benchmark")
    assert resp.status_code == 200
    data = resp.json()
    assert "metrics" in data and "cases" in data
    assert len(data["cases"]) == data["dataset_size"]
