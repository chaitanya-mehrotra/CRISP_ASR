from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def _parse_fintech(source: str) -> list[dict]:
    resp = client.post("/api/parse", json={"source": source, "mode": "fintech"})
    assert resp.status_code == 200
    return resp.json()["findings"]


def _preview_fintech(source: str, finding: dict) -> dict:
    resp = client.post("/api/repair-preview", json={
        "source": source,
        "mode": "fintech",
        "rule_id": finding["id"],
        "line": finding["line"],
        "column": finding["column"],
    })
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_repair_otp_weak_randomness():
    source = "import random\notp_code = random.randint(100000, 999999)\n"
    finding, = _parse_fintech(source)
    patch = _preview_fintech(source, finding)
    assert "random.SystemRandom().randint" in patch["source"]
    assert patch["checks"] == {"syntax": True, "compilation": True, "rescan": True}
    assert patch["remaining_findings"] == 0


def test_repair_monetary_float_to_decimal_with_import():
    source = "def fee(amount):\n    fee_rate = 0.025\n    return amount * fee_rate\n"
    finding, = _parse_fintech(source)
    patch = _preview_fintech(source, finding)
    assert "from decimal import Decimal" in patch["source"]
    assert "Decimal('0.025')" in patch["source"]
    assert patch["remaining_findings"] == 0


def test_repair_hardcoded_api_key_to_env_var():
    source = "api_key = 'sk_test_synthetic_999'\n"
    finding, = _parse_fintech(source)
    patch = _preview_fintech(source, finding)
    assert "import os" in patch["source"]
    assert 'os.environ.get("API_KEY", "")' in patch["source"]
    assert patch["remaining_findings"] == 0


def test_repair_sql_fstring_to_parameterized_query():
    source = "def load_acct(cursor, acct_id):\n    cursor.execute(f'SELECT balance FROM accounts WHERE id = {acct_id}')\n"
    finding, = _parse_fintech(source)
    patch = _preview_fintech(source, finding)
    assert "SELECT balance FROM accounts WHERE id = ?" in patch["source"]
    assert "(acct_id,)" in patch["source"]
    assert patch["remaining_findings"] == 0


def test_repair_tls_verify_false_and_log_redaction():
    source = (
        "import logging\n"
        "import requests\n\n"
        "def send(url, pin):\n"
        "    logging.info(f'Sending request pin={pin}')\n"
        "    return requests.post(url, verify=False)\n"
    )
    resp = client.post("/api/repair-preview/all", json={"source": source, "mode": "fintech"})
    assert resp.status_code == 200, resp.text
    batch = resp.json()
    assert batch["repair_count"] == 2
    assert batch["remaining_findings"] == 0
    assert "[REDACTED]" in batch["source"]
    assert "verify=True" in batch["source"]


def test_business_logic_findings_are_manual_only():
    source = (
        "def transfer_money(from_acct, to_acct, amount):\n"
        "    from_acct['balance'] -= amount\n"
        "    to_acct['balance'] += amount\n"
    )
    findings = _parse_fintech(source)
    assert findings
    for f in findings:
        assert not f["repairable"]
        assert f["repair_mode"] == "manual"
        resp = client.post("/api/repair-preview", json={
            "source": source,
            "mode": "fintech",
            "rule_id": f["id"],
            "line": f["line"],
            "column": f["column"],
        })
        assert resp.status_code == 409
