"""Safe, deterministic AST-based repair templates for FinTech & banking findings."""

from __future__ import annotations

import ast
import re

from .repair_templates import SourceEdit, weak_randomness_edit


SENSITIVE_REDACT_WORDS = {
    "password", "passwd", "pwd", "pin", "otp", "cvv", "cvc", "card_number", "pan",
    "ssn", "token", "secret", "api_key", "private_key", "auth_token", "account_number",
}


def _has_import(source: str, module_or_symbol: str) -> bool:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    for node in tree.body:
        if isinstance(node, ast.Import):
            if any(alias.name == module_or_symbol and alias.asname is None for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom) and node.module == "decimal":
            if any(alias.name == module_or_symbol and alias.asname is None for alias in node.names):
                return True
    return False


def _credential_env_edit(var_name: str, value_node: ast.Constant, lines: list[str], source: str, label: str) -> SourceEdit | None:
    if value_node.lineno != value_node.end_lineno:
        return None
    env_name = re.sub(r"[^A-Za-z0-9_]", "_", var_name).upper()
    replacement = f'os.environ.get("{env_name}", "")'
    prepend = None if _has_import(source, "os") else "import os"
    return SourceEdit(
        line=value_node.lineno,
        start=value_node.col_offset,
        end=value_node.end_col_offset,
        replacement=replacement,
        explanation=f"Externalize hardcoded {label} to environment variable {env_name}.",
        guided=True,
        prepend_import=prepend,
    )


def _monetary_decimal_edit(value_node: ast.expr, lines: list[str], source: str) -> SourceEdit | None:
    if value_node.lineno != value_node.end_lineno:
        return None
    # Transform float(x) -> Decimal(str(x)) and float literals 10.50 -> Decimal('10.50')
    class DecimalTransformer(ast.NodeTransformer):
        def __init__(self) -> None:
            self.changed = False

        def visit_Call(self, call: ast.Call) -> ast.AST:
            self.generic_visit(call)
            if isinstance(call.func, ast.Name) and call.func.id == "float" and len(call.args) == 1 and not call.keywords:
                self.changed = True
                arg = call.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    return ast.Call(func=ast.Name(id="Decimal", ctx=ast.Load()), args=[arg], keywords=[])
                str_call = ast.Call(func=ast.Name(id="str", ctx=ast.Load()), args=[arg], keywords=[])
                return ast.Call(func=ast.Name(id="Decimal", ctx=ast.Load()), args=[str_call], keywords=[])
            return call

        def visit_Constant(self, const: ast.Constant) -> ast.AST:
            if isinstance(const.value, float):
                self.changed = True
                return ast.Call(
                    func=ast.Name(id="Decimal", ctx=ast.Load()),
                    args=[ast.Constant(value=repr(const.value))],
                    keywords=[],
                )
            return const

    copied = ast.fix_missing_locations(DecimalTransformer().visit(ast.parse(ast.unparse(value_node), mode="eval").body))
    replacement = ast.unparse(copied)
    if replacement == ast.unparse(value_node):
        return None
    prepend = None if _has_import(source, "Decimal") else "from decimal import Decimal"
    return SourceEdit(
        line=value_node.lineno,
        start=value_node.col_offset,
        end=value_node.end_col_offset,
        replacement=replacement,
        explanation="Replace binary floating-point monetary arithmetic with exact Decimal representation.",
        guided=True,
        prepend_import=prepend,
    )


def _tls_verify_edit(call: ast.Call, path: str, lines: list[str]) -> SourceEdit | None:
    if path == "ssl._create_unverified_context":
        target = call.func
        if not isinstance(target, ast.Attribute) or not isinstance(target.value, ast.Name):
            return None
        if target.lineno != target.end_lineno:
            return None
        replacement = f"{target.value.id}.create_default_context"
        return SourceEdit(
            line=target.lineno,
            start=target.col_offset,
            end=target.end_col_offset,
            replacement=replacement,
            explanation="Use ssl.create_default_context() so TLS certificates are verified by default.",
        )

    for kw in call.keywords:
        if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
            if kw.value.lineno != kw.value.end_lineno:
                return None
            return SourceEdit(
                line=kw.value.lineno,
                start=kw.value.col_offset,
                end=kw.value.end_col_offset,
                replacement="True",
                explanation="Enable TLS certificate verification (verify=True) for financial API requests.",
            )
    return None


def _log_redaction_edit(call: ast.Call, lines: list[str]) -> SourceEdit | None:
    if not call.args or call.lineno != call.end_lineno:
        return None
    first = call.args[0]
    if not isinstance(first, ast.JoinedStr):
        return None
    if first.lineno != first.end_lineno:
        return None

    changed = False
    new_values: list[ast.expr] = []
    for part in first.values:
        if isinstance(part, ast.FormattedValue):
            expr_names = {
                sub.id.lower() if isinstance(sub, ast.Name) else sub.attr.lower()
                for sub in ast.walk(part.value)
                if isinstance(sub, (ast.Name, ast.Attribute))
            }
            if expr_names & SENSITIVE_REDACT_WORDS:
                changed = True
                new_values.append(ast.Constant(value="[REDACTED]"))
                continue
        new_values.append(part)

    if not changed:
        return None
    redacted_str = ast.JoinedStr(values=new_values)
    replacement = ast.unparse(redacted_str)
    return SourceEdit(
        line=first.lineno,
        start=first.col_offset,
        end=first.end_col_offset,
        replacement=replacement,
        explanation="Redact sensitive authentication or financial fields from log output.",
    )


def _sql_parameterize_edit(call: ast.Call, lines: list[str]) -> SourceEdit | None:
    if len(call.args) != 1 or call.keywords or call.lineno != call.end_lineno:
        return None
    sql_arg = call.args[0]
    if not isinstance(sql_arg, ast.JoinedStr) or sql_arg.lineno != sql_arg.end_lineno:
        return None

    query_parts: list[str] = []
    params: list[ast.expr] = []
    for part in sql_arg.values:
        if isinstance(part, ast.Constant) and isinstance(part.value, str):
            query_parts.append(part.value)
        elif isinstance(part, ast.FormattedValue) and isinstance(part.value, (ast.Name, ast.Attribute)):
            query_parts.append("?")
            params.append(part.value)
        else:
            return None

    if not params:
        return None
    query_literal = repr("".join(query_parts))
    params_tuple = ast.unparse(ast.Tuple(elts=params, ctx=ast.Load()))
    replacement = f"{query_literal}, {params_tuple}"
    return SourceEdit(
        line=sql_arg.lineno,
        start=sql_arg.col_offset,
        end=sql_arg.end_col_offset,
        replacement=replacement,
        explanation="Convert interpolated SQL into a parameterized query. Confirm '?' vs '%s' placeholder for your DB driver.",
        guided=True,
    )


def choose_fintech_edit(
    node: ast.AST,
    rule_id: str,
    context_label: str,
    target_node: ast.AST,
    lines: list[str],
    source: str,
) -> SourceEdit | None:
    if rule_id in {"FIN-AUTH-001", "FIN-AUTH-002"} and isinstance(node, ast.Call):
        return weak_randomness_edit(node, lines)
    if rule_id == "FIN-AUTH-004" and isinstance(target_node, ast.Constant):
        return _credential_env_edit(context_label, target_node, lines, source, "credential")
    if rule_id == "FIN-DB-002" and isinstance(target_node, ast.Constant):
        return _credential_env_edit(context_label, target_node, lines, source, "database credential")
    if rule_id == "FIN-CRYPTO-002" and isinstance(target_node, ast.Constant):
        return _credential_env_edit(context_label, target_node, lines, source, "cryptographic key")
    if rule_id == "FIN-TXN-001" and isinstance(target_node, ast.expr):
        return _monetary_decimal_edit(target_node, lines, source)
    if rule_id == "FIN-CRYPTO-003" and isinstance(node, ast.Call):
        return _tls_verify_edit(node, context_label, lines)
    if rule_id == "FIN-PRIV-001" and isinstance(node, ast.Call):
        return _log_redaction_edit(node, lines)
    if rule_id == "FIN-DB-001" and isinstance(node, ast.Call):
        return _sql_parameterize_edit(node, lines)
    return None
