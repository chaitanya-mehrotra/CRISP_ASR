"""Labelled synthetic FinTech & banking benchmark dataset for reproducible evaluation."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BenchmarkCase:
    id: str
    category: str
    description: str
    source: str
    expected_rule_ids: tuple[str, ...]
    repairable: bool = False
    functional_test: str = ""


BENCHMARK_DATASET: tuple[BenchmarkCase, ...] = (
    # --- Insecure cases (Positive) ---
    BenchmarkCase(
        id="BM-01",
        category="Authentication & Authorization",
        description="Predictable OTP generation using random.randint",
        source=(
            "import random\n\n"
            "def generate_otp():\n"
            "    otp_code = random.randint(100000, 999999)\n"
            "    return str(otp_code)\n"
        ),
        expected_rule_ids=("FIN-AUTH-001",),
        repairable=True,
        functional_test="code = generate_otp(); assert len(code) == 6 and code.isdigit()",
    ),
    BenchmarkCase(
        id="BM-02",
        category="Authentication & Authorization",
        description="Weak session token using random.choices",
        source=(
            "import random\n\n"
            "def create_session_token():\n"
            "    session_token = ''.join(random.choices('abcdef0123456789', k=32))\n"
            "    return session_token\n"
        ),
        expected_rule_ids=("FIN-AUTH-002",),
        repairable=True,
        functional_test="tok = create_session_token(); assert len(tok) == 32",
    ),
    BenchmarkCase(
        id="BM-03",
        category="Authentication & Authorization",
        description="Insecure PIN hashing with MD5",
        source=(
            "import hashlib\n\n"
            "def hash_pin(pin: str) -> str:\n"
            "    return hashlib.md5(pin.encode()).hexdigest()\n"
        ),
        expected_rule_ids=("FIN-AUTH-003",),
    ),
    BenchmarkCase(
        id="BM-04",
        category="Authentication & Authorization",
        description="Hardcoded payment gateway API key",
        source=(
            "def get_gateway_headers():\n"
            "    api_key = 'sk_test_synthetic_99887766'\n"
            "    return {'Authorization': f'Bearer {api_key}'}\n"
        ),
        expected_rule_ids=("FIN-AUTH-004",),
        repairable=True,
        functional_test="hdrs = get_gateway_headers(); assert 'Authorization' in hdrs",
    ),
    BenchmarkCase(
        id="BM-05",
        category="Authentication & Authorization",
        description="Transfer function without visible authorization check",
        source=(
            "from decimal import Decimal\n\n"
            "def transfer_funds(ledger, from_acct, to_acct, amount, idempotency_key):\n"
            "    if amount <= Decimal('0'):\n"
            "        raise ValueError('Invalid amount')\n"
            "    with ledger.atomic():\n"
            "        ledger.move(from_acct, to_acct, amount, idempotency_key)\n"
        ),
        expected_rule_ids=("FIN-AUTH-005",),
    ),
    BenchmarkCase(
        id="BM-06",
        category="Financial Transactions",
        description="Floating-point arithmetic for monetary balance",
        source=(
            "def calculate_total(unit_price: str, qty: int):\n"
            "    total_amount = float(unit_price) * qty\n"
            "    return total_amount\n"
        ),
        expected_rule_ids=("FIN-TXN-001",),
        repairable=True,
        functional_test="from decimal import Decimal; assert calculate_total('10.10', 3) == Decimal('30.30')",
    ),
    BenchmarkCase(
        id="BM-07",
        category="Financial Transactions",
        description="Float literal in fee calculation",
        source=(
            "def compute_fee(amount):\n"
            "    fee_rate = 0.025\n"
            "    return amount * fee_rate\n"
        ),
        expected_rule_ids=("FIN-TXN-001",),
        repairable=True,
        functional_test="from decimal import Decimal; assert compute_fee(Decimal('100')) == Decimal('2.500')",
    ),
    BenchmarkCase(
        id="BM-08",
        category="Financial Transactions",
        description="Missing transaction amount validation",
        source=(
            "def deposit(account, amount, current_user):\n"
            "    if current_user != account['owner_id']:\n"
            "        raise PermissionError('Denied')\n"
            "    with account['lock']:\n"
            "        account['balance'] += amount\n"
        ),
        expected_rule_ids=("FIN-TXN-002",),
    ),
    BenchmarkCase(
        id="BM-09",
        category="Financial Transactions",
        description="Non-atomic balance update in withdrawal",
        source=(
            "def withdraw(account, amount, current_user):\n"
            "    if current_user != account['owner_id']:\n"
            "        raise PermissionError('Denied')\n"
            "    if amount <= 0:\n"
            "        raise ValueError('Must be positive')\n"
            "    if account['balance'] >= amount:\n"
            "        account['balance'] -= amount\n"
        ),
        expected_rule_ids=("FIN-TXN-003",),
    ),
    BenchmarkCase(
        id="BM-10",
        category="Financial Transactions",
        description="Payment handler missing idempotency protection",
        source=(
            "def process_payment(account, amount, current_user):\n"
            "    if current_user != account['owner_id']:\n"
            "        raise PermissionError('Denied')\n"
            "    if amount <= 0:\n"
            "        raise ValueError('Must be positive')\n"
            "    with account['lock']:\n"
            "        account['balance'] -= amount\n"
        ),
        expected_rule_ids=("FIN-TXN-004",),
    ),
    BenchmarkCase(
        id="BM-11",
        category="Database Security",
        description="SQL injection via f-string in account lookup",
        source=(
            "import sqlite3\n\n"
            "def fetch_balance(cursor, account_id):\n"
            "    cursor.execute(f'SELECT balance FROM accounts WHERE id = {account_id}')\n"
            "    return cursor.fetchone()\n"
        ),
        expected_rule_ids=("FIN-DB-001",),
        repairable=True,
        functional_test=(
            "import sqlite3\n"
            "conn = sqlite3.connect(':memory:')\n"
            "cur = conn.cursor()\n"
            "cur.execute('CREATE TABLE accounts (id INT, balance TEXT)')\n"
            "cur.execute('INSERT INTO accounts VALUES (1, \"500.00\")')\n"
            "assert fetch_balance(cur, 1) == ('500.00',)"
        ),
    ),
    BenchmarkCase(
        id="BM-12",
        category="Database Security",
        description="Hardcoded database connection string",
        source=(
            "def get_db_url():\n"
            "    database_url = 'postgresql://bank_user:synthetic_pass@localhost:5432/ledger'\n"
            "    return database_url\n"
        ),
        expected_rule_ids=("FIN-DB-002",),
        repairable=True,
        functional_test="assert isinstance(get_db_url(), str)",
    ),
    BenchmarkCase(
        id="BM-13",
        category="Cryptography & Communication",
        description="Weak SHA-1 hash for transaction receipt digest",
        source=(
            "import hashlib\n\n"
            "def sign_receipt(payload: bytes) -> str:\n"
            "    return hashlib.sha1(payload).hexdigest()\n"
        ),
        expected_rule_ids=("FIN-CRYPTO-001",),
    ),
    BenchmarkCase(
        id="BM-14",
        category="Cryptography & Communication",
        description="Hardcoded JWT signing key",
        source=(
            "def get_signing_key():\n"
            "    jwt_secret = 'synthetic-hmac-signing-key-value'\n"
            "    return jwt_secret\n"
        ),
        expected_rule_ids=("FIN-CRYPTO-002",),
        repairable=True,
        functional_test="assert isinstance(get_signing_key(), str)",
    ),
    BenchmarkCase(
        id="BM-15",
        category="Cryptography & Communication",
        description="Disabled TLS certificate verification in payment API call",
        source=(
            "import requests\n\n"
            "def call_gateway(url, payload):\n"
            "    return requests.post(url, json=payload, verify=False, timeout=5)\n"
        ),
        expected_rule_ids=("FIN-CRYPTO-003",),
        repairable=True,
    ),
    BenchmarkCase(
        id="BM-16",
        category="Cryptography & Communication",
        description="Unverified SSL context creation",
        source=(
            "import ssl\n\n"
            "def build_tls_context():\n"
            "    return ssl._create_unverified_context()\n"
        ),
        expected_rule_ids=("FIN-CRYPTO-003",),
        repairable=True,
        functional_test="import ssl; ctx = build_tls_context(); assert isinstance(ctx, ssl.SSLContext)",
    ),
    BenchmarkCase(
        id="BM-17",
        category="Privacy & Data Protection",
        description="Logging sensitive PIN via f-string",
        source=(
            "import logging\n"
            "logger = logging.getLogger('bank')\n\n"
            "def audit_login(user_id, pin):\n"
            "    logger.info(f'Login attempt user={user_id} pin={pin}')\n"
            "    return True\n"
        ),
        expected_rule_ids=("FIN-PRIV-001",),
        repairable=True,
        functional_test="assert audit_login('u1', '1234') is True",
    ),
    BenchmarkCase(
        id="BM-18",
        category="Privacy & Data Protection",
        description="API response returning sensitive card_number and cvv",
        source=(
            "def get_card_details(card_id, card_number, cvv):\n"
            "    return {'card_id': card_id, 'card_number': card_number, 'cvv': cvv}\n"
        ),
        expected_rule_ids=("FIN-PRIV-002",),
    ),
    BenchmarkCase(
        id="BM-19",
        category="Privacy & Data Protection",
        description="Cleartext storage of CVV in JSON dump",
        source=(
            "import json\n\n"
            "def save_card(handle, card_id, cvv):\n"
            "    json.dump({'card_id': card_id, 'cvv': cvv}, handle)\n"
        ),
        expected_rule_ids=("FIN-PRIV-003",),
    ),
    # --- Secure control cases (Negative: should produce 0 findings) ---
    BenchmarkCase(
        id="BM-20",
        category="Authentication & Authorization",
        description="Secure OTP generation using secrets.randbelow",
        source=(
            "import secrets\n\n"
            "def generate_otp():\n"
            "    return f'{secrets.randbelow(1_000_000):06d}'\n"
        ),
        expected_rule_ids=(),
    ),
    BenchmarkCase(
        id="BM-21",
        category="Authentication & Authorization",
        description="Secure PBKDF2 password hashing and env API key",
        source=(
            "import hashlib\n"
            "import os\n\n"
            "API_KEY = os.environ.get('BANK_API_KEY', '')\n\n"
            "def hash_pin(pin: str, salt: bytes) -> bytes:\n"
            "    return hashlib.pbkdf2_hmac('sha256', pin.encode(), salt, 600_000)\n"
        ),
        expected_rule_ids=(),
    ),
    BenchmarkCase(
        id="BM-22",
        category="Financial Transactions",
        description="Secure atomic Decimal transfer with auth, validation, and idempotency",
        source=(
            "from decimal import Decimal\n\n"
            "def transfer_funds(ledger, from_acct, to_acct, amount: Decimal, current_user, idempotency_key):\n"
            "    if current_user != from_acct['owner_id']:\n"
            "        raise PermissionError('Unauthorized')\n"
            "    if amount <= Decimal('0'):\n"
            "        raise ValueError('Amount must be positive')\n"
            "    if ledger.exists(idempotency_key):\n"
            "        return ledger.get(idempotency_key)\n"
            "    with ledger.atomic():\n"
            "        from_acct['balance'] -= amount\n"
            "        to_acct['balance'] += amount\n"
        ),
        expected_rule_ids=(),
    ),
    BenchmarkCase(
        id="BM-23",
        category="Database Security",
        description="Parameterized SQLite query",
        source=(
            "def fetch_balance(cursor, account_id):\n"
            "    cursor.execute('SELECT balance FROM accounts WHERE id = ?', (account_id,))\n"
            "    return cursor.fetchone()\n"
        ),
        expected_rule_ids=(),
    ),
    BenchmarkCase(
        id="BM-24",
        category="Cryptography & Communication",
        description="Verified TLS request and SHA-256 digest",
        source=(
            "import hashlib\n"
            "import requests\n\n"
            "def send_signed(url, payload: bytes):\n"
            "    digest = hashlib.sha256(payload).hexdigest()\n"
            "    return requests.post(url, data=payload, headers={'X-Digest': digest}, verify=True, timeout=10)\n"
        ),
        expected_rule_ids=(),
    ),
    BenchmarkCase(
        id="BM-25",
        category="Privacy & Data Protection",
        description="Masked logging and safe API response",
        source=(
            "import logging\n"
            "logger = logging.getLogger('bank')\n\n"
            "def get_masked_card(card_id, last4):\n"
            "    logger.info(f'Fetched card {card_id}')\n"
            "    return {'card_id': card_id, 'last4': last4}\n"
        ),
        expected_rule_ids=(),
    ),
    BenchmarkCase(
        id="BM-26",
        category="Financial Transactions",
        description="Non-security random sampling in Monte Carlo risk simulation",
        source=(
            "import random\n\n"
            "def simulate_risk_samples(n: int):\n"
            "    return [random.randint(1, 100) for _ in range(n)]\n"
        ),
        expected_rule_ids=(),
    ),
)
