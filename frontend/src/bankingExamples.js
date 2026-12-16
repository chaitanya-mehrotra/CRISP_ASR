export const bankingExamples = [
  {
    id: 'bank-auth',
    name: 'bank_auth.py',
    title: 'Customer Authentication',
    category: 'Authentication & Authorization',
    summary: 'Demonstrates hardcoded API credentials, weak MD5 PIN hashing, and sensitive PIN logging in an authentication service.',
    standards: ['CWE-798', 'CWE-916', 'CWE-532', 'PCI DSS 8.3'],
    source: `import hashlib
import logging

logger = logging.getLogger("bank.auth")
AUTH_API_KEY = "sk_test_synthetic_auth_key_001"

def hash_customer_pin(pin: str) -> str:
    # Weak fast hash without salt for customer PINs
    return hashlib.md5(pin.encode()).hexdigest()

def authenticate_customer(customer_id: str, pin: str, stored_hash: str) -> bool:
    logger.info(f"Authenticating customer={customer_id} pin={pin}")
    return hash_customer_pin(pin) == stored_hash
`,
  },
  {
    id: 'otp-service',
    name: 'otp_service.py',
    title: 'OTP Generation',
    category: 'Authentication & Authorization',
    summary: 'Demonstrates predictable random-module OTP and session token generation vulnerable to PRNG state prediction.',
    standards: ['CWE-330', 'OWASP A07:2021', 'PCI DSS 8.3'],
    source: `import random

def generate_transaction_otp() -> str:
    otp_code = random.randint(100000, 999999)
    return str(otp_code)

def create_mfa_session_token() -> str:
    session_token = "".join(random.choices("0123456789abcdef", k=32))
    return session_token
`,
  },
  {
    id: 'balance-manager',
    name: 'balance_manager.py',
    title: 'Account Balance Management',
    category: 'Financial Transactions',
    summary: 'Demonstrates binary floating-point rounding drift in balance and fee calculations plus a non-atomic withdrawal check.',
    standards: ['CWE-682', 'CWE-362', 'OWASP A04:2021'],
    source: `def compute_wire_fee(principal):
    fee_rate = 0.0175
    total_fee = float(principal) * fee_rate
    return total_fee

def withdraw_funds(account, amount, current_user):
    if current_user != account["owner_id"]:
        raise PermissionError("Unauthorized")
    if amount <= 0:
        raise ValueError("Amount must be positive")
    if account["balance"] >= amount:
        account["balance"] -= amount
    return account["balance"]
`,
  },
  {
    id: 'fund-transfer',
    name: 'fund_transfer.py',
    title: 'Financial Transactions',
    category: 'Financial Transactions',
    summary: 'Demonstrates missing authorization, missing amount validation, non-atomic balance updates, and missing idempotency protection.',
    standards: ['CWE-862', 'CWE-20', 'CWE-362', 'CWE-841'],
    source: `def transfer_funds(ledger, source_acct, dest_acct, amount):
    # Business-logic risks: no auth check, no amount check, no lock, no idempotency key
    source_acct["balance"] -= amount
    dest_acct["balance"] += amount
    return {"status": "completed", "transferred": amount}
`,
  },
  {
    id: 'digital-wallet',
    name: 'digital_wallet.py',
    title: 'Digital Wallet Operations',
    category: 'Privacy & Data Protection',
    summary: 'Demonstrates hardcoded signing keys, cleartext CVV serialization, and unsafe API responses exposing cardholder data.',
    standards: ['CWE-321', 'CWE-312', 'CWE-200', 'PCI DSS 3.4'],
    source: `import json

WALLET_SIGNING_KEY = "synthetic-wallet-hmac-key-2026"

def store_wallet_card(handle, card_id: str, card_number: str, cvv: str):
    json.dump({"card_id": card_id, "card_number": card_number, "cvv": cvv}, handle)

def get_wallet_card_summary(card_id: str, card_number: str, cvv: str):
    return {"card_id": card_id, "card_number": card_number, "cvv": cvv}
`,
  },
  {
    id: 'ledger-db',
    name: 'ledger_db.py',
    title: 'Banking Database Interactions',
    category: 'Database Security',
    summary: 'Demonstrates hardcoded database connection credentials and SQL injection via dynamic f-string query construction.',
    standards: ['CWE-89', 'CWE-798', 'PCI DSS 6.2.4'],
    source: `import sqlite3

DATABASE_URL = "postgresql://ledger_app:synthetic_db_secret@db.internal:5432/core_banking"

def get_account_balance(cursor: sqlite3.Cursor, account_id: str):
    cursor.execute(f"SELECT balance FROM accounts WHERE account_id = {account_id}")
    return cursor.fetchone()
`,
  },
  {
    id: 'payment-gateway-api',
    name: 'payment_gateway_api.py',
    title: 'Financial API Communication',
    category: 'Cryptography & Communication',
    summary: 'Demonstrates disabled TLS certificate verification, weak SHA-1 payload digests, and hardcoded merchant API keys.',
    standards: ['CWE-295', 'CWE-327', 'CWE-798', 'PCI DSS 4.2.1'],
    source: `import hashlib
import requests

MERCHANT_API_KEY = "sk_test_synthetic_merchant_7788"

def submit_payment(gateway_url: str, payload: bytes):
    digest = hashlib.sha1(payload).hexdigest()
    return requests.post(
        gateway_url,
        data=payload,
        headers={"X-Signature": digest, "X-Api-Key": MERCHANT_API_KEY},
        verify=False,
        timeout=10,
    )
`,
  },
];
