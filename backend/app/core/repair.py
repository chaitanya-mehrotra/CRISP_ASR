import ast
from io import StringIO

from .rules import find_weaknesses
from .verification import verify_candidate


class UnsupportedRepair(ValueError):
    pass


def _prepend_imports(lines: list[str], imports: list[str], changes: list[dict] | None = None) -> None:
    """Prepend missing import lines to line 1 while preserving line-1 change tracking."""
    unique = []
    for imp in imports:
        if imp and imp not in unique:
            unique.append(imp)
    if not unique:
        return
    newline = "\r\n" if lines[0].endswith("\r\n") else "\n"
    prefix = newline.join(unique) + newline
    existing_line1 = lines[0]
    lines[0] = prefix + existing_line1
    if changes is not None:
        line1_entry = next((c for c in changes if c["line"] == 1), None)
        if line1_entry is not None:
            line1_entry["after"] = prefix + line1_entry["after"]
            line1_entry["notes"].append(f"Add required import: {', '.join(unique)}.")
        else:
            changes.insert(0, {
                "line": 1,
                "before": existing_line1.rstrip("\r\n"),
                "after": (prefix + existing_line1).rstrip("\r\n"),
                "notes": [f"Add required import: {', '.join(unique)}."],
            })


def preview_repair(source: str, rule_id: str, line: int, column: int, mode: str = "general") -> dict:
    original = find_weaknesses(ast.parse(source), source, include_edits=True, mode=mode)
    selected = next(
        (
            finding for finding in original
            if (finding["id"], finding["line"], finding["column"]) == (rule_id, line, column)
        ),
        None,
    )
    edit = selected.get("_edit") if selected else None
    if edit is None:
        raise UnsupportedRepair("No repair template matches this finding in the submitted source.")

    lines = StringIO(source, newline="").readlines()
    before = lines[edit.line - 1]
    after = edit.apply(before)
    lines[edit.line - 1] = after

    changes = None
    if edit.prepend_import:
        changes = [{
            "line": edit.line,
            "before": before.rstrip("\r\n"),
            "after": after.rstrip("\r\n"),
            "notes": [edit.explanation],
        }]
        _prepend_imports(lines, [edit.prepend_import], changes)

    patched_source = "".join(lines)

    result = {
        "source": patched_source,
        "line": edit.line,
        "before": before.rstrip("\r\n"),
        "after": after.rstrip("\r\n"),
        "explanation": edit.explanation,
        **verify_candidate(patched_source, original, selected, mode=mode),
    }
    if changes is not None:
        result["changes"] = changes
    return result


def preview_available_repairs(source: str, mode: str = "general") -> dict:
    """Stage non-overlapping template edits and validate the complete candidate."""
    original = find_weaknesses(ast.parse(source), source, include_edits=True, mode=mode)
    supported = [finding for finding in original if finding.get("_edit") is not None]
    if not supported:
        raise UnsupportedRepair("These findings require manual review.")

    lines = StringIO(source, newline="").readlines()
    changes = []
    selected = []
    imports_to_add = []
    last_line, leftmost = 0, 0
    for finding in sorted(supported, key=lambda item: (item["_edit"].line, -item["_edit"].start)):
        edit = finding["_edit"]
        if edit.line == last_line and edit.end > leftmost:
            continue
        before = lines[edit.line - 1]
        after = edit.apply(before)
        if edit.line != last_line:
            changes.append({
                "line": edit.line,
                "before": before.rstrip("\r\n"),
                "after": after.rstrip("\r\n"),
                "notes": [edit.explanation],
            })
        else:
            changes[-1]["after"] = after.rstrip("\r\n")
            changes[-1]["notes"].append(edit.explanation)
        lines[edit.line - 1] = after
        last_line, leftmost = edit.line, edit.start
        selected.append(finding)
        if edit.prepend_import:
            imports_to_add.append(edit.prepend_import)

    _prepend_imports(lines, imports_to_add, changes)
    patched = "".join(lines)
    return {
        "source": patched,
        "changes": changes,
        "repair_count": len(selected),
        "deferred_count": len(supported) - len(selected),
        "manual_findings": len(original) - len(supported),
        **verify_candidate(patched, original, selected, mode=mode),
    }
