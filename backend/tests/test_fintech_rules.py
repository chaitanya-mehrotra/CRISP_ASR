import pytest
from fastapi.testclient import TestClient

from app.core.parser import inspect_source
from app.main import app


client = TestClient(app)


def test_general_mode_remains_default_and_excludes_fintech_rules():
    source = (
        "def compute_fee(amount):\n"
        "    fee_rate = 0.025\n"
        "    return amount * fee_rate\n"
    )
    assert inspect_source(source)["findings"] == []
    assert inspect_source(source, mode="general")["findings"] == []
    fintech_findings = inspect_source(source, mode="fintech")["findings"]
    assert len(fintech_findings) == 1
    assert fintech_findings[0]["id"] == "FIN-TXN-001"


def test_rules_endpoint_supports_fintech_mode():
    general = client.get("/api/rules").json()
    fintech = client.get("/api/rules?mode=fintech").json()
    assert len(general) == 8
    assert len(fintech) == 8 + 17
    fintech_ids = {r["id"] for r in fintech}
    assert {"FIN-AUTH-001", "FIN-TXN-001", "FIN-DB-001", "FIN-CRYPTO-003", "FIN-PRIV-001"} <= fintech_ids


@pytest.mark.parametrize(
    ("source", "expected_id", "expected_type"),
    [
        ("import random\notp_code = random.randint(100000, 999999)\n", "FIN-AUTH-001", "confirmed_pattern"),
        ("import random\nsession_token = random.choice('abc')\n", "FIN-AUTH-002", "confirmed_pattern"),
        ("import hashlib\npin_hash = hashlib.md5(pin.encode()).hexdigest()\n", "FIN-AUTH-003", "confirmed_pattern"),
        ("api_key = 'sk_test_synthetic_12345'\n", "FIN-AUTH-004", "confirmed_pattern"),
        ("def transfer(acct_a, acct_b, amount):\n    with db.atomic():\n        if amount > 0:\n            pass\n", "FIN-AUTH-005", "potential_business_logic"),
        ("balance = float(raw_amount)\n", "FIN-TXN-001", "confirmed_pattern"),
        ("def deposit(acct, amount, current_user):\n    if current_user == acct.owner_id:\n        with db.atomic():\n            acct.balance += amount\n", "FIN-TXN-002", "potential_business_logic"),
        ("def withdraw(acct, amount, current_user):\n    if current_user == acct.owner_id and amount > 0:\n        if acct.balance >= amount:\n            acct.balance -= amount\n", "FIN-TXN-003", "potential_business_logic"),
        ("def charge(acct, amount, current_user):\n    if current_user == acct.owner_id and amount > 0:\n        with db.atomic():\n            acct.balance -= amount\n", "FIN-TXN-004", "potential_business_logic"),
        ("cursor.execute(f'SELECT * FROM accounts WHERE id = {acct_id}')\n", "FIN-DB-001", "confirmed_pattern"),
        ("database_url = 'postgresql://u:p@localhost/db'\n", "FIN-DB-002", "confirmed_pattern"),
        ("import hashlib\ndigest = hashlib.sha1(payload).hexdigest()\n", "FIN-CRYPTO-001", "confirmed_pattern"),
        ("jwt_secret = 'synthetic-secret-key'\n", "FIN-CRYPTO-002", "confirmed_pattern"),
        ("import requests\nrequests.post(url, json=data, verify=False)\n", "FIN-CRYPTO-003", "confirmed_pattern"),
        ("import logging\nlogging.info(f'Auth for user={uid} otp={otp}')\n", "FIN-PRIV-001", "confirmed_pattern"),
        ("def api_card(card_number, cvv):\n    return {'card_number': card_number, 'cvv': cvv}\n", "FIN-PRIV-002", "potential_business_logic"),
        ("import json\njson.dumps({'cvv': cvv})\n", "FIN-PRIV-003", "confirmed_pattern"),
    ],
)
def test_fintech_rules_detect_expected_patterns(source, expected_id, expected_type):
    findings = inspect_source(source, mode="fintech")["findings"]
    matched = [f for f in findings if f["id"] == expected_id]
    assert matched, f"Expected {expected_id} in {findings}"
    assert matched[0]["detection_type"] == expected_type
    assert matched[0]["financial_impact"]
    assert matched[0]["standards"]
