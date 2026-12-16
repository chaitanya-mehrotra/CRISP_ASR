"""Domain-specific AST security rules for FinTech and banking Python applications."""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass, field

from .context import ast_chain
from .symbols import Symbols


@dataclass(frozen=True)
class FinTechRule:
    id: str
    title: str
    severity: str
    category: str
    risk: str
    fix: str
    example: str
    financial_impact: str
    cwe: str
    standards: tuple[str, ...] = field(default_factory=tuple)
    detection_type: str = "confirmed_pattern"
    question: str = ""


FINTECH_RULES: dict[str, FinTechRule] = {
    rule.id: rule
    for rule in (
        FinTechRule(
            id="FIN-AUTH-001",
            title="Insecure OTP / verification code generation",
            severity="critical",
            category="Authentication & Authorization",
            risk="Python's standard random module uses a predictable Mersenne Twister PRNG. Attackers can predict or brute-force one-time passwords (OTPs) used for 2FA or transaction authorization.",
            fix="Use the secrets module (e.g., secrets.randbelow or random.SystemRandom) to generate cryptographically secure OTPs.",
            example="import secrets\n\notp = f\"{secrets.randbelow(1_000_000):06d}\"",
            financial_impact="Account takeover, unauthorized wire transfers, and fraudulent payment approvals.",
            cwe="CWE-330",
            standards=("CWE-330", "OWASP A07:2021", "OWASP API2:2023", "PCI DSS 8.3"),
            detection_type="confirmed_pattern",
            question="Is this OTP or verification code used to authorize logins or financial transactions?",
        ),
        FinTechRule(
            id="FIN-AUTH-002",
            title="Weak session or authentication token generation",
            severity="high",
            category="Authentication & Authorization",
            risk="Predictable random generators, timestamps, or UUID1 values allow attackers to guess active banking session IDs or API bearer tokens.",
            fix="Generate session and API tokens using secrets.token_urlsafe(32) or secrets.token_hex(32).",
            example="import secrets\n\nsession_token = secrets.token_urlsafe(32)",
            financial_impact="Session hijacking leading to unauthorized access to customer balances and payment endpoints.",
            cwe="CWE-330",
            standards=("CWE-330", "OWASP A07:2021", "OWASP API2:2023", "PCI DSS 8.2"),
            detection_type="confirmed_pattern",
            question="Does this token grant authenticated access to customer accounts or APIs?",
        ),
        FinTechRule(
            id="FIN-AUTH-003",
            title="Insecure password or PIN hashing/storage",
            severity="critical",
            category="Authentication & Authorization",
            risk="Using fast unsalted hashes (MD5, SHA-1, or plain SHA-256) or plaintext comparisons for passwords/PINs makes credential databases vulnerable to rapid offline cracking.",
            fix="Use a slow, salted password hashing algorithm such as Argon2, bcrypt, or hashlib.pbkdf2_hmac with a unique salt and high iteration count.",
            example="import hashlib, os\n\nsalt = os.urandom(16)\npin_hash = hashlib.pbkdf2_hmac('sha256', pin.encode(), salt, 600_000)",
            financial_impact="Mass compromise of customer credentials and ATM/wallet PINs in the event of a database leak.",
            cwe="CWE-916",
            standards=("CWE-916", "OWASP A02:2021", "PCI DSS 8.3.2"),
            detection_type="confirmed_pattern",
            question="Are customer passwords or PINs hashed with a dedicated key-stretching function and per-user salt?",
        ),
        FinTechRule(
            id="FIN-AUTH-004",
            title="Hardcoded authentication credentials or API keys",
            severity="critical",
            category="Authentication & Authorization",
            risk="Embedding passwords, API keys, or client secrets directly in source code exposes them to anyone with repository, artifact, or log access.",
            fix="Load secrets from environment variables or a dedicated secrets manager (e.g., os.environ.get) and rotate any exposed credentials.",
            example="import os\n\napi_key = os.environ.get('PAYMENT_API_KEY', '')",
            financial_impact="Unauthorized access to payment gateways, merchant accounts, and core banking APIs.",
            cwe="CWE-798",
            standards=("CWE-798", "OWASP A07:2021", "OWASP API2:2023", "PCI DSS 8.6"),
            detection_type="confirmed_pattern",
            question="Can this credential be injected via environment variables or a vault instead of source code?",
        ),
        FinTechRule(
            id="FIN-AUTH-005",
            title="Potentially missing authorization check in financial operation",
            severity="high",
            category="Authentication & Authorization",
            risk="A sensitive financial function (transfer, withdraw, refund, approve, or account update) does not show an explicit role, permission, or ownership check in its body or decorators.",
            fix="Enforce explicit authorization and account-ownership verification before executing any state-changing financial operation.",
            example="if current_user.id != account.owner_id:\n    raise PermissionError('Unauthorized account access')",
            financial_impact="Broken object-level authorization (BOLA) allowing users to drain or manipulate other customers' accounts.",
            cwe="CWE-862",
            standards=("CWE-862", "OWASP A01:2021", "OWASP API1:2023", "PCI DSS 7.2"),
            detection_type="potential_business_logic",
            question="Where is caller identity and account ownership verified before this operation executes?",
        ),
        FinTechRule(
            id="FIN-TXN-001",
            title="Floating-point arithmetic used for monetary values",
            severity="high",
            category="Financial Transactions",
            risk="Binary floating-point numbers (float) cannot accurately represent base-10 decimals like 0.1 or 0.01, causing rounding drift in balances, interest, and fees.",
            fix="Use decimal.Decimal initialized from strings (or integer minor units such as cents) with explicit rounding rules for all monetary calculations.",
            example="from decimal import Decimal, ROUND_HALF_UP\n\namount = Decimal('19.99')\nfee = (amount * Decimal('0.025')).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)",
            financial_impact="Silent ledger imbalances, rounding exploits (salami slicing), and reconciliation failures.",
            cwe="CWE-682",
            standards=("CWE-682", "OWASP A04:2021"),
            detection_type="confirmed_pattern",
            question="Should this monetary value use Decimal with explicit quantization or integer minor units?",
        ),
        FinTechRule(
            id="FIN-TXN-002",
            title="Missing or insufficient transaction amount validation",
            severity="high",
            category="Financial Transactions",
            risk="Transaction functions accepting an amount parameter without checking for negative, zero, or non-finite values may allow reverse transfers or balance inflation.",
            fix="Validate that transaction amounts are strictly positive, finite, and within configured transaction limits.",
            example="if amount <= Decimal('0'):\n    raise ValueError('Transaction amount must be positive')",
            financial_impact="Attackers submitting negative transfer amounts to credit their own account while debiting another.",
            cwe="CWE-20",
            standards=("CWE-20", "OWASP A04:2021", "OWASP API4:2023"),
            detection_type="potential_business_logic",
            question="What happens if a caller passes 0, a negative number, or an excessively large amount?",
        ),
        FinTechRule(
            id="FIN-TXN-003",
            title="Potentially non-atomic balance update / race condition",
            severity="high",
            category="Financial Transactions",
            risk="Checking an account balance and then updating it without a lock, database transaction, or atomic conditional update exposes the ledger to TOCTOU double-spend races.",
            fix="Wrap balance checks and updates inside an atomic database transaction with row-level locking (e.g., SELECT ... FOR UPDATE) or an optimistic version check.",
            example="with db.transaction():\n    row = db.execute('SELECT balance FROM accounts WHERE id = ? FOR UPDATE', (acct_id,)).fetchone()\n    if row.balance < amount:\n        raise ValueError('Insufficient funds')",
            financial_impact="Concurrent withdrawal/transfer requests causing double-spending and negative account balances.",
            cwe="CWE-362",
            standards=("CWE-362", "OWASP A04:2021", "OWASP API4:2023"),
            detection_type="potential_business_logic",
            question="Are balance verification and debit executed atomically under concurrency?",
        ),
        FinTechRule(
            id="FIN-TXN-004",
            title="Potentially missing duplicate transaction / idempotency protection",
            severity="medium",
            category="Financial Transactions",
            risk="Payment or transfer handlers without an idempotency key or unique transaction reference check may process retried requests multiple times.",
            fix="Require a client-supplied idempotency_key or unique transaction_id and enforce uniqueness before committing the ledger entry.",
            example="if ledger.exists(idempotency_key):\n    return ledger.get_by_key(idempotency_key)",
            financial_impact="Duplicate charges, double payouts, and customer disputes on network retries.",
            cwe="CWE-841",
            standards=("CWE-841", "OWASP A04:2021", "OWASP API4:2023"),
            detection_type="potential_business_logic",
            question="How does this handler prevent duplicate execution when a client retries a timed-out request?",
        ),
        FinTechRule(
            id="FIN-DB-001",
            title="Unsafe SQL query construction in financial database call",
            severity="critical",
            category="Database Security",
            risk="Interpolating or concatenating variables directly into SQL strings passed to execute() enables SQL injection against financial ledgers and customer records.",
            fix="Use parameterized queries with placeholders (?, %s, or :name) and pass user-controlled values as a separate parameter tuple.",
            example="cursor.execute('SELECT balance FROM accounts WHERE account_id = ?', (account_id,))",
            financial_impact="Unauthorized reading or modification of account balances, transaction histories, and customer PII.",
            cwe="CWE-89",
            standards=("CWE-89", "OWASP A03:2021", "PCI DSS 6.2.4"),
            detection_type="confirmed_pattern",
            question="Are all dynamic values bound as query parameters rather than formatted into the SQL string?",
        ),
        FinTechRule(
            id="FIN-DB-002",
            title="Hardcoded database credentials or connection secret",
            severity="critical",
            category="Database Security",
            risk="Database passwords or authenticated connection URIs hardcoded in Python modules can be leaked via version control or error tracebacks.",
            fix="Retrieve database credentials and connection strings from environment variables or a secrets vault.",
            example="import os\n\ndb_url = os.environ.get('DATABASE_URL', '')",
            financial_impact="Direct unauthorized access to core banking and ledger databases.",
            cwe="CWE-798",
            standards=("CWE-798", "OWASP A07:2021", "PCI DSS 3.5"),
            detection_type="confirmed_pattern",
            question="Can database credentials be externalized to environment configuration?",
        ),
        FinTechRule(
            id="FIN-CRYPTO-001",
            title="Weak cryptographic algorithm in financial context",
            severity="high",
            category="Cryptography & Communication",
            risk="Legacy algorithms such as MD5, SHA-1, DES, RC4, or AES-ECB lack modern collision or semantic security guarantees for financial integrity.",
            fix="Use SHA-256/SHA-3 for digests, HMAC-SHA256 for message authentication, and AES-GCM or ChaCha20-Poly1305 for authenticated encryption.",
            example="import hashlib\n\ntx_digest = hashlib.sha256(payload).hexdigest()",
            financial_impact="Signature forgery, tampered transaction payloads, and weak protection of stored financial records.",
            cwe="CWE-327",
            standards=("CWE-327", "OWASP A02:2021", "PCI DSS 4.2"),
            detection_type="confirmed_pattern",
            question="Is a modern, authenticated cryptographic primitive used for this financial operation?",
        ),
        FinTechRule(
            id="FIN-CRYPTO-002",
            title="Hardcoded cryptographic or signing key",
            severity="critical",
            category="Cryptography & Communication",
            risk="Hardcoding HMAC, JWT, or encryption keys allows anyone with source access to forge payment tokens or decrypt sensitive financial data.",
            fix="Load cryptographic keys from environment variables, KMS, or HSM-backed key stores.",
            example="import os\n\nsigning_key = os.environ.get('JWT_SIGNING_KEY', '')",
            financial_impact="Forgery of signed payment webhooks, JWTs, and encrypted cardholder payloads.",
            cwe="CWE-321",
            standards=("CWE-321", "OWASP A02:2021", "PCI DSS 3.6"),
            detection_type="confirmed_pattern",
            question="Is this cryptographic key managed outside the codebase with rotation support?",
        ),
        FinTechRule(
            id="FIN-CRYPTO-003",
            title="Disabled SSL/TLS certificate verification in financial API call",
            severity="critical",
            category="Cryptography & Communication",
            risk="Disabling TLS certificate validation (verify=False or unverified SSL context) exposes payment and banking traffic to man-in-the-middle interception.",
            fix="Keep verify=True and use ssl.create_default_context() with a trusted CA bundle.",
            example="import requests\n\nresp = requests.post(gateway_url, json=payload, verify=True, timeout=10)",
            financial_impact="Interception or alteration of payment authorizations, API tokens, and customer banking data in transit.",
            cwe="CWE-295",
            standards=("CWE-295", "OWASP A02:2021", "PCI DSS 4.2.1"),
            detection_type="confirmed_pattern",
            question="Is TLS certificate verification enforced for all external payment and banking endpoints?",
        ),
        FinTechRule(
            id="FIN-PRIV-001",
            title="Sensitive financial or authentication data exposed in logs",
            severity="high",
            category="Privacy & Data Protection",
            risk="Logging passwords, PINs, OTPs, CVVs, card numbers, SSNs, or API tokens writes sensitive secrets to log files and monitoring pipelines.",
            fix="Redact or mask sensitive fields before logging and never log authentication secrets or card verification codes.",
            example="logger.info('Processed payment for account=%s', mask_account(account_id))",
            financial_impact="Regulatory breach, insider exposure of customer PII/cardholder data, and credential replay.",
            cwe="CWE-532",
            standards=("CWE-532", "OWASP A09:2021", "PCI DSS 3.4"),
            detection_type="confirmed_pattern",
            question="Are all sensitive identifiers and secrets masked or omitted from log messages?",
        ),
        FinTechRule(
            id="FIN-PRIV-002",
            title="Potentially unsafe financial API response exposing sensitive fields",
            severity="medium",
            category="Privacy & Data Protection",
            risk="Returning raw dictionary payloads containing fields like password, pin, cvv, secret, or full card_number risks leaking sensitive data in API responses.",
            fix="Use explicit response schemas/serializers that strip secrets and mask account/card numbers (e.g., last 4 digits only).",
            example="return {'account_id': acct.id, 'card_last4': card_number[-4:], 'balance': str(acct.balance)}",
            financial_impact="Excessive data exposure in financial APIs leading to PII and payment credential leakage.",
            cwe="CWE-200",
            standards=("CWE-200", "OWASP API3:2023", "PCI DSS 3.4"),
            detection_type="potential_business_logic",
            question="Does this API response filter out internal secrets and mask cardholder/PII fields?",
        ),
        FinTechRule(
            id="FIN-PRIV-003",
            title="Insecure cleartext storage of sensitive financial data",
            severity="high",
            category="Privacy & Data Protection",
            risk="Writing card numbers, CVVs, PINs, or customer secrets directly to local files or JSON storage without encryption violates data protection controls.",
            fix="Never persist CVV/PINs; encrypt or tokenize any stored account identifiers using strong authenticated encryption.",
            example="# Store tokenized reference instead of raw cardholder data\nstorage.write(json.dumps({'token': card_token}))",
            financial_impact="Exposure of cardholder and customer identity data from disk, backups, or temp files.",
            cwe="CWE-312",
            standards=("CWE-312", "OWASP A02:2021", "PCI DSS 3.5"),
            detection_type="confirmed_pattern",
            question="Is sensitive financial data tokenized or encrypted before persistence?",
        ),
    )
}


OTP_WORDS = {"otp", "pin", "code", "passcode", "verification", "mfa", "two_factor", "2fa"}
TOKEN_WORDS = {"token", "session", "auth", "bearer", "jwt", "csrf", "nonce", "api_key"}
CREDENTIAL_NAMES = {
    "password", "passwd", "pwd", "pin", "secret", "secret_key", "api_key", "apikey",
    "auth_token", "access_token", "client_secret", "private_key", "master_key",
}
DB_CREDENTIAL_NAMES = {"db_password", "db_pass", "database_password", "database_url", "db_url", "dsn", "conn_str"}
CRYPTO_KEY_NAMES = {"signing_key", "hmac_key", "aes_key", "encryption_key", "jwt_secret", "jwt_key", "cipher_key"}
SENSITIVE_LOG_WORDS = {
    "password", "passwd", "pwd", "pin", "otp", "cvv", "cvc", "card_number", "pan",
    "ssn", "token", "secret", "api_key", "private_key", "auth_token", "account_number",
}
MONETARY_WORDS = {
    "amount", "balance", "price", "fee", "total", "subtotal", "tax", "interest",
    "payment", "deposit", "withdraw", "withdrawal", "transfer", "credit", "debit", "currency", "usd", "eur", "inr",
}
TXN_FUNC_WORDS = {"transfer", "withdraw", "deposit", "pay", "payment", "charge", "refund", "debit", "credit", "settle"}
AUTH_CHECK_WORDS = {"authorize", "check_auth", "require_auth", "verify_user", "check_permission", "is_owner", "has_role", "permission", "role", "current_user", "owner_id", "authenticate"}
SQL_EXEC_METHODS = {"execute", "executemany", "executescript"}
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "critical", "exception", "log"}


def _words(name: str) -> set[str]:
    normalized = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()
    return {w for w in normalized.split("_") if w}


def _has_word(name: str, vocab: set[str]) -> bool:
    lowered = name.lower()
    if lowered in vocab:
        return True
    parts = _words(name)
    return bool(parts & vocab)


def _enclosing_target_name(node: ast.AST, symbols: Symbols) -> str:
    cur = node
    while (parent := symbols.parents.get(cur)) is not None:
        if isinstance(parent, (ast.Assign, ast.AnnAssign)) and parent.value is cur:
            targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    return t.id
                if isinstance(t, ast.Attribute):
                    return t.attr
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return parent.name
        if isinstance(parent, ast.keyword) and parent.arg:
            return parent.arg
        cur = parent
    return ""


def _expr_names(node: ast.AST, *, include_literals: bool = True) -> set[str]:
    names: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            names.add(sub.id.lower())
        elif isinstance(sub, ast.Attribute):
            names.add(sub.attr.lower())
        elif include_literals and isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            for word in SENSITIVE_LOG_WORDS:
                if re.search(rf"\b{re.escape(word)}\b", sub.value.lower()):
                    names.add(word)
    return names


def _is_sql_string(expr: ast.expr) -> bool:
    text = ""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        text = expr.value
    elif isinstance(expr, ast.JoinedStr):
        text = " ".join(v.value for v in expr.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
    elif isinstance(expr, ast.BinOp) and isinstance(expr.left, ast.Constant) and isinstance(expr.left.value, str):
        text = expr.left.value
    elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        if isinstance(expr.func.value, ast.Constant) and isinstance(expr.func.value.value, str):
            text = expr.func.value.value
    upper = text.upper()
    return any(kw in upper for kw in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WHERE "))


def _is_dynamic_sql(expr: ast.expr) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in expr.values)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        return True
    return False


def _make_finding(
    rule: FinTechRule,
    node: ast.AST,
    call_label: str,
    origin: str,
    column_fn,
    edit=None,
) -> dict:
    data = asdict(rule)
    data["standards"] = list(rule.standards)
    data.update({
        "call": call_label,
        "line": node.lineno,
        "column": column_fn(node.lineno, node.col_offset),
        "end_line": node.end_lineno or node.lineno,
        "end_column": column_fn(node.end_lineno or node.lineno, node.end_col_offset or node.col_offset),
        "repairable": edit is not None,
        "repair_mode": ("guided" if edit.guided else "preview") if edit else "manual",
        "ast_chain": ast_chain(node) if isinstance(node, ast.Call) else [type(node).__name__],
        "origin": origin,
        "impact": rule.financial_impact,
        "question": rule.question,
    })
    if edit is not None:
        data["_edit"] = edit
    return data


def find_fintech_weaknesses(
    tree: ast.Module,
    source: str,
    symbols: Symbols,
    lines: list[str],
    column_fn,
    choose_fintech_edit_fn,
) -> list[dict]:
    """Scan a parsed Python module for FinTech & banking security patterns."""
    findings: list[dict] = []
    has_star = any(scope.bindings["*"] for scope in symbols.scopes.values())

    for node in ast.walk(tree):
        # 1. Function-level business logic & transaction checks
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_lower = node.name.lower()
            is_txn_fn = _has_word(node.name, TXN_FUNC_WORDS)
            arg_names = [a.arg.lower() for a in node.args.args]
            body_text = ast.unparse(node).lower()

            if is_txn_fn:
                # FIN-AUTH-005: missing auth check in sensitive financial function
                has_decorator_auth = any(
                    any(w in ast.unparse(dec).lower() for w in ("auth", "login", "permission", "role", "protect", "jwt"))
                    for dec in node.decorator_list
                )
                has_body_auth = any(w in body_text for w in AUTH_CHECK_WORDS)
                if not has_decorator_auth and not has_body_auth:
                    rule = FINTECH_RULES["FIN-AUTH-005"]
                    findings.append(_make_finding(
                        rule, node, f"def {node.name}(...)",
                        f"Sensitive financial function '{node.name}' shows no explicit authorization or ownership check.",
                        column_fn,
                    ))

                # FIN-TXN-002: missing amount validation
                if any("amount" in a for a in arg_names):
                    has_amount_check = bool(
                        re.search(r"amount\s*(<=|<|>|>=)\s*(?:decimal\s*\(\s*['\"]?0|0)", body_text)
                    ) or "validate_amount" in body_text
                    if not has_amount_check:
                        rule = FINTECH_RULES["FIN-TXN-002"]
                        findings.append(_make_finding(
                            rule, node, f"def {node.name}(..., amount, ...)",
                            f"Function '{node.name}' accepts 'amount' without a visible positive-value validation.",
                            column_fn,
                        ))

                # FIN-TXN-003: non-atomic balance check-then-act
                if "balance" in body_text and ("-=" in body_text or "+=" in body_text or re.search(r"balance\s*=", body_text)):
                    has_atomic = any(w in body_text for w in ("for update", "with_for_update", "lock", "atomic", "transaction(", "begin("))
                    if not has_atomic:
                        rule = FINTECH_RULES["FIN-TXN-003"]
                        findings.append(_make_finding(
                            rule, node, f"def {node.name}(...)",
                            f"Balance read/update in '{node.name}' has no visible lock or atomic transaction boundary.",
                            column_fn,
                        ))

                # FIN-TXN-004: missing idempotency key
                if any(w in fn_lower for w in ("transfer", "pay", "payment", "charge", "refund")):
                    has_idempotency = any(w in body_text or any(w in a for a in arg_names) for w in ("idempotency", "tx_id", "transaction_id", "request_id", "dedup"))
                    if not has_idempotency:
                        rule = FINTECH_RULES["FIN-TXN-004"]
                        findings.append(_make_finding(
                            rule, node, f"def {node.name}(...)",
                            f"Transaction handler '{node.name}' has no visible idempotency key or duplicate check.",
                            column_fn,
                        ))

        # 2. Assignment checks: hardcoded credentials, keys, float monetary values
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
            if value is None:
                continue
            for target in targets:
                if not isinstance(target, (ast.Name, ast.Attribute)):
                    continue
                tname = target.id if isinstance(target, ast.Name) else target.attr
                tlower = tname.lower()

                # Hardcoded DB credentials (FIN-DB-002)
                if isinstance(value, ast.Constant) and isinstance(value.value, str) and value.value.strip():
                    if tlower in DB_CREDENTIAL_NAMES or (
                        ("db" in tlower or "database" in tlower) and any(k in tlower for k in ("pass", "pwd", "secret", "url", "dsn"))
                        and ("://" in value.value or len(value.value) >= 4)
                    ):
                        rule = FINTECH_RULES["FIN-DB-002"]
                        edit = None if has_star else choose_fintech_edit_fn(node, "FIN-DB-002", tname, value, lines, source)
                        findings.append(_make_finding(
                            rule, node, f"{tname} = '***'",
                            f"Literal database credential assigned to '{tname}'.",
                            column_fn, edit=edit,
                        ))
                        continue

                    # Hardcoded crypto signing key (FIN-CRYPTO-002)
                    if tlower in CRYPTO_KEY_NAMES or (
                        any(k in tlower for k in ("hmac", "jwt", "signing", "encrypt", "aes")) and "key" in tlower
                    ):
                        rule = FINTECH_RULES["FIN-CRYPTO-002"]
                        edit = None if has_star else choose_fintech_edit_fn(node, "FIN-CRYPTO-002", tname, value, lines, source)
                        findings.append(_make_finding(
                            rule, node, f"{tname} = '***'",
                            f"Literal cryptographic key assigned to '{tname}'.",
                            column_fn, edit=edit,
                        ))
                        continue

                    # Hardcoded auth credentials / API keys (FIN-AUTH-004)
                    if tlower in CREDENTIAL_NAMES or any(k in tlower for k in ("api_key", "secret_key", "auth_token", "client_secret")):
                        if not value.value.startswith("${"):
                            rule = FINTECH_RULES["FIN-AUTH-004"]
                            edit = None if has_star else choose_fintech_edit_fn(node, "FIN-AUTH-004", tname, value, lines, source)
                            findings.append(_make_finding(
                                rule, node, f"{tname} = '***'",
                                f"Hardcoded credential literal assigned to '{tname}'.",
                                column_fn, edit=edit,
                            ))
                            continue

                # Monetary float literal or float() call (FIN-TXN-001)
                if _has_word(tname, MONETARY_WORDS):
                    has_float_literal = any(
                        isinstance(sub, ast.Constant) and isinstance(sub.value, float)
                        for sub in ast.walk(value)
                    )
                    has_float_call = any(
                        isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "float"
                        for sub in ast.walk(value)
                    )
                    if has_float_literal or has_float_call:
                        rule = FINTECH_RULES["FIN-TXN-001"]
                        edit = None if has_star else choose_fintech_edit_fn(node, "FIN-TXN-001", tname, value, lines, source)
                        findings.append(_make_finding(
                            rule, node, f"{tname} = {ast.unparse(value)}",
                            f"Floating-point value used in monetary variable '{tname}'.",
                            column_fn, edit=edit,
                        ))

        # 3. Call-level checks
        elif isinstance(node, ast.Call):
            path = symbols.path(node)
            func_name = node.func.attr if isinstance(node.func, ast.Attribute) else (node.func.id if isinstance(node.func, ast.Name) else "")
            target_name = _enclosing_target_name(node, symbols)

            # FIN-AUTH-001 & FIN-AUTH-002: weak randomness in OTP or session/token context
            if path.startswith("random.") and path.split(".")[-1] in {"randint", "randrange", "choice", "choices", "getrandbits", "randbytes", "random"}:
                if _has_word(target_name, OTP_WORDS):
                    rule = FINTECH_RULES["FIN-AUTH-001"]
                    edit = None if has_star else choose_fintech_edit_fn(node, "FIN-AUTH-001", path, node, lines, source)
                    findings.append(_make_finding(
                        rule, node, path,
                        f"Predictable {path} used for OTP/verification context '{target_name}'.",
                        column_fn, edit=edit,
                    ))
                elif _has_word(target_name, TOKEN_WORDS):
                    rule = FINTECH_RULES["FIN-AUTH-002"]
                    edit = None if has_star else choose_fintech_edit_fn(node, "FIN-AUTH-002", path, node, lines, source)
                    findings.append(_make_finding(
                        rule, node, path,
                        f"Predictable {path} used for session/token context '{target_name}'.",
                        column_fn, edit=edit,
                    ))

            # FIN-AUTH-003 & FIN-CRYPTO-001: weak hashing
            if path in {"hashlib.md5", "hashlib.sha1"} or (
                path == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant)
                and str(node.args[0].value).lower() in {"md5", "sha1"}
            ):
                arg_names = _expr_names(node)
                if _has_word(target_name, {"password", "passwd", "pin", "passcode"}) or any(w in arg_names for w in ("password", "passwd", "pin", "passcode")):
                    rule = FINTECH_RULES["FIN-AUTH-003"]
                    findings.append(_make_finding(
                        rule, node, path,
                        f"Weak hash {path} used for password/PIN storage.",
                        column_fn,
                    ))
                else:
                    rule = FINTECH_RULES["FIN-CRYPTO-001"]
                    findings.append(_make_finding(
                        rule, node, path,
                        f"Weak cryptographic hash {path} used in financial module.",
                        column_fn,
                    ))

            # FIN-DB-001: unsafe SQL construction
            if func_name in SQL_EXEC_METHODS and node.args:
                sql_arg = node.args[0]
                if _is_dynamic_sql(sql_arg) and _is_sql_string(sql_arg):
                    rule = FINTECH_RULES["FIN-DB-001"]
                    edit = None if has_star else choose_fintech_edit_fn(node, "FIN-DB-001", func_name, node, lines, source)
                    findings.append(_make_finding(
                        rule, node, f"{func_name}(...)",
                        "SQL query built dynamically using string interpolation or concatenation.",
                        column_fn, edit=edit,
                    ))

            # FIN-CRYPTO-003: disabled TLS verification
            if path == "ssl._create_unverified_context" or (
                any(kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False for kw in node.keywords)
            ):
                rule = FINTECH_RULES["FIN-CRYPTO-003"]
                edit = None if has_star else choose_fintech_edit_fn(node, "FIN-CRYPTO-003", path or func_name, node, lines, source)
                findings.append(_make_finding(
                    rule, node, path or func_name,
                    "TLS certificate verification is explicitly disabled.",
                    column_fn, edit=edit,
                ))

            # FIN-PRIV-001: sensitive data in logs / print
            if (func_name in LOG_METHODS and (
                "log" in ast.unparse(node.func).lower() or path.startswith("logging.")
            )) or path == "builtins.print" or func_name == "print":
                logged_names = _expr_names(node, include_literals=False)
                if logged_names & SENSITIVE_LOG_WORDS:
                    matched = sorted(logged_names & SENSITIVE_LOG_WORDS)
                    rule = FINTECH_RULES["FIN-PRIV-001"]
                    edit = None if has_star else choose_fintech_edit_fn(node, "FIN-PRIV-001", func_name, node, lines, source)
                    findings.append(_make_finding(
                        rule, node, path or func_name,
                        f"Potentially sensitive field(s) ({', '.join(matched)}) included in log/print output.",
                        column_fn, edit=edit,
                    ))

            # FIN-PRIV-003: cleartext storage of sensitive financial data
            if func_name in {"write", "dump", "dumps"} and (_expr_names(node) & {"cvv", "cvc", "pin", "card_number", "pan", "ssn", "password"}):
                matched = sorted(_expr_names(node) & {"cvv", "cvc", "pin", "card_number", "pan", "ssn", "password"})
                rule = FINTECH_RULES["FIN-PRIV-003"]
                findings.append(_make_finding(
                    rule, node, func_name,
                    f"Sensitive field(s) ({', '.join(matched)}) written to cleartext storage.",
                    column_fn,
                ))

        # 4. Return dict exposing sensitive fields (FIN-PRIV-002)
        elif isinstance(node, ast.Return) and isinstance(node.value, ast.Dict):
            exposed = []
            for key in node.value.keys:
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    if key.value.lower() in {"password", "passwd", "pin", "cvv", "cvc", "secret", "card_number", "ssn", "private_key"}:
                        exposed.append(key.value)
            if exposed:
                rule = FINTECH_RULES["FIN-PRIV-002"]
                findings.append(_make_finding(
                    rule, node, "return {...}",
                    f"API/function return dictionary includes sensitive key(s): {', '.join(exposed)}.",
                    column_fn,
                ))

    return findings
