# CRISPR-ASR: AST-Based Automated Vulnerability Detection and Software Repair for FinTech and Banking Applications

Team HelixForge's AST-based automated software security analysis and repair platform, enhanced for Python-based banking, digital payment, wallet, and financial API applications. The workspace includes a Monaco Python editor backed by FastAPI, an interactive Security Dashboard, 7 synthetic banking demonstrations, and a reproducible research benchmark suite.

## FinTech and Banking Problem Statement

Python is widely used in FinTech backends, payment gateways, ledger services, and financial APIs. Vulnerabilities such as predictable OTP generation (`random`), binary floating-point arithmetic on monetary values (`float`), SQL injection in ledger queries, hardcoded API/database credentials, disabled TLS verification, and sensitive data logging (PINs, CVVs, tokens) can lead to direct financial loss, unauthorized transfers, and regulatory breaches.

## Project Objectives

- Detect both **confirmed insecure code patterns** and **potential business-logic flaws** in Python banking/FinTech code using deterministic AST analysis.
- Preserve all existing General Python Security rules (`CWE-95`, `CWE-78`, `CWE-502`, `CWE-330`, `CWE-295`, `CWE-327`, `CWE-367`, `CWE-732`) and backward-compatible APIs.
- Provide safe, deterministic, previewable AST-based repairs with syntax, compilation, and re-scan verification without executing arbitrary uploaded code.
- Map findings to CWE, OWASP Top 10, OWASP API Security Top 10, and PCI DSS security principles.
- Evaluate detection and repair quality reproducibly using a labelled synthetic FinTech benchmark dataset.

## System Architecture

```mermaid
flowchart LR
    UI["React + Monaco Frontend<br/>(Security Dashboard, Banking Demos, Benchmark View)"] -->|POST /api/parse?mode=fintech| API["FastAPI Backend"]
    API --> Parser["AST Parser & Symbol Resolver<br/>(parser.py, symbols.py)"]
    Parser --> General["General Security Rules<br/>(rules.py: 8 CWEs)"]
    Parser --> FinTech["FinTech & Banking Rules<br/>(fintech_rules.py: 17 Rules)"]
    API -->|POST /api/repair-preview| Repair["Repair Engine<br/>(repair.py, repair_templates.py, fintech_repairs.py)"]
    Repair --> Verify["Verification Gate<br/>(Syntax, Compile, Re-scan)"]
    API -->|GET /api/benchmark| Bench["Benchmark Runner<br/>(benchmark.py + 26-case Synthetic Dataset)"]
```

## Domain-Specific Vulnerability Categories (FinTech Mode)

| Category | Rule IDs | Coverage | Auto-Repair |
|---|---|---|---|
| **Authentication & Authorization** | `FIN-AUTH-001`..`005` | Weak OTP, weak session token, insecure PIN/password hashing, hardcoded API keys, missing auth check | `FIN-AUTH-001`, `002`, `004` |
| **Financial Transactions** | `FIN-TXN-001`..`004` | Floating-point monetary arithmetic, missing amount validation, non-atomic balance update, missing idempotency | `FIN-TXN-001` (`Decimal`) |
| **Database Security** | `FIN-DB-001`..`002` | Unsafe dynamic SQL query construction, hardcoded DB credentials/URIs | `FIN-DB-001`, `002` |
| **Cryptography & Communication** | `FIN-CRYPTO-001`..`003` | Weak hash algorithms, hardcoded signing keys, disabled TLS verification | `FIN-CRYPTO-002`, `003` |
| **Privacy & Data Protection** | `FIN-PRIV-001`..`003` | Sensitive data in logs, unsafe API responses exposing secrets/CVV, cleartext sensitive storage | `FIN-PRIV-001` (Redaction) |

> **Important Distinction:** Confirmed patterns (e.g., `verify=False`, `float` in monetary expressions, hardcoded keys, f-string SQL) are distinguished from `potential_business_logic` findings (e.g., missing authorization, missing idempotency, non-atomic balance updates), which are presented for manual review and never blindly rewritten.

## Banking Demonstration Walkthrough

1. Open **Banking Demos** in the sidebar.
2. Select any of the 7 synthetic modules (`bank_auth.py`, `otp_service.py`, `balance_manager.py`, `fund_transfer.py`, `digital_wallet.py`, `ledger_db.py`, `payment_gateway_api.py`).
3. Click **Load & Analyze in FinTech Mode** to inspect the code, Security Dashboard metrics, and categorized findings.
4. Expand any repairable finding and click **Preview repair** (or **Preview available repairs** for batch mode) to inspect the diff and validation checks (`syntax`, `compilation`, `rescan`).
5. Click **Apply and re-scan** to update the editor buffer and re-verify.
6. Click **Download Security Report** to export the JSON report containing severity counts, financial impact, verification results, and unresolved manual-review items.

## Testing & Reproducible Benchmark Results

Run the full backend test suite (86 tests covering general rules, FinTech rules, repairs, verification, auth, and benchmarking):

```powershell
cd backend
python -m pytest -v
```

Run the reproducible FinTech benchmark (`26` labelled synthetic cases: `19` insecure, `7` secure controls) via `GET /api/benchmark` or the **Benchmarks** tab in the UI. Observed results:

- **Accuracy:** 100.0% (`TP=19, TN=7, FP=0, FN=0`)
- **Precision / Recall / F1-Score:** 1.0 / 1.0 / 1.0
- **False Positive Rate:** 0.0%
- **Automated Repair Success Rate:** 100.0% (`11/11` repairable cases verified)
- **Functional Correctness After Repair:** 100.0% (`10/10` isolated `-I` subprocess tests passed)
- **Average Execution Time:** ~`0.49 ms` analysis / ~`0.66 ms` repair

## Limitations & Future Scope

- **Not a Compliance Certification:** CRISPR-ASR is a developer-focused static analysis and repair tool. It does **not** certify PCI DSS compliance, regulatory readiness, or complete application security.
- **Intra-procedural Scope:** AST analysis operates per-file and does not perform cross-file taint tracking or runtime penetration testing.
- **Future Scope:** Multi-file project call-graph analysis, SARIF export, and CI/CD pre-commit integration.

## Windows setup

Use Python 3.11 or later and Node.js 22.12 or later. Run the backend and frontend in separate PowerShell terminals from the repository root.

### Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Interactive API documentation is at http://127.0.0.1:8000/docs.

### Frontend

```powershell
cd frontend
npm ci
npm run dev
```

Open the URL printed by Vite. Edit a sample or select **Open Python file** to load a UTF-8 .py file, then select **Run analysis**. Pick a statement in the outline to jump to its source line. Session history records analysis attempts until the page reloads.

### Verification

From `backend`, run ` .\.venv\Scripts\python.exe -m pytest -q`. From `frontend`, run `npm run build`.

See [project status](PROJECT_STATUS.md) and the [implementation roadmap](docs/ROADMAP.md).

## Security findings

Open **Weak randomness demo** and select **Run analysis**. Expand the CWE-330 finding, select **Highlight source**, and try replacing the token generator with the suggested secrets-based approach. Re-run analysis to check the edited source.

The scanner flags selected patterns involving dynamic evaluation, shell commands, object deserialization, and security-sensitive randomness. It recognizes unambiguous module-level imports and aliases and suppresses names that are rebound in the file. Security-sensitive names for randomness are a hint. Review the origin and intended use of values before changing code. The scanner does not trace arbitrary data flow across functions or files. Fix guidance and snippets are for manual editing, and an empty result only means that the supported patterns were not found.

## Preview and apply a repair

Expand the **Weak randomness** finding in the demo and select **Preview repair**. Review the changed line, the parse and compilation checks, and the re-scan result. Select **Apply and re-scan** to edit the open buffer, then select **Download .py** to save a copy. The editor's normal Undo command reverses the applied edit.

The preview uses the existing random-module reference and replaces the selected generator method with the same method on SystemRandom, keeping the arguments and surrounding source. Direct function imports, star imports, detected writes to random-module attributes, and targets that cannot be edited without discarding formatting stay in manual review. Validation compiles and re-scans without executing the uploaded code. It does not run behavioral tests or establish that the whole file is secure.

## Expanded analysis and guided repairs

The API resolves names per lexical scope and recognizes unambiguous direct imports and aliases. Input evidence is limited to local syntax, parameters, and simple assignments. Conditional imports, rebinding, dynamic imports and cross-file data flow limit what the scanner can prove. Source highlighting uses end-exclusive Monaco positions and supports multi-line calls.

Guided previews cover simple module-qualified YAML load calls and fixed plain literal POSIX subprocess.run calls. YAML may change accepted input types. Shell previews require checking the executable and deployment platform. Dynamic evaluation and pickle-family findings stay in manual review. Verification checks syntax, compilation, and scanner results without executing code.

### Module and API map

- backend/app/core/symbols.py indexes scopes, imports, and simple assignments.
- backend/app/core/context.py produces bounded local evidence and learning prompts.
- backend/app/core/rules.py adds exact ranges and repair modes to findings from POST /api/parse.
- backend/app/core/repair_templates.py builds source edits from matching AST nodes.
- backend/app/core/repair.py checks the selected target and stages an edit.
- backend/app/core/verification.py rejects invalid candidates, unresolved targets, and unexpected scanner results. POST /api/repair-preview returns verification for accepted candidates.
- The workspace exports the current Python buffer and a source-free JSON security report. The report includes the current findings and the latest verified edit applied to that exact source, if available.

Use the YAML loader or Fixed shell command example to try guided preview. The Code breakdown tab shows functions, classes, imports, calls, and branch constructs. Open Why this spot? on a finding for its node chain, local evidence, and self-check.

### Additional rule coverage

Rule scope includes explicit TLS verification bypasses (CWE-295), MD5 and SHA-1 calls for review (CWE-327), temporary file naming with mktemp (CWE-367), and world-writable POSIX chmod modes (CWE-732). These checks use resolved imports and visible arguments. Explicit non-security hashes using usedforsecurity=False are excluded. Each rule offers guidance for manual review. Load **File and connection checks demo** to see all four.

## Local accounts

Select **Sign in** in the header to create a local account or to sign in. The Python scanner and examples are also available to guests. Accounts and expiring sessions are stored in backend/accounts.sqlite3. The login panel is designed for the localhost classroom prototype.


## Sample Python files

Use the [sample checklist](samples/README.md) for one-rule demonstrations and the [larger demos](samples/09_Larger_Multi_Issue_Demos/README.md) for before-and-after scans covering multiple findings. Open a sample in the workspace and select **Run analysis**.
