"""Unified Git diff parser extracting files, hunks, renames, binary markers, and line numbers."""

import re

from guardrail.models import DiffLine, FileDiff

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    """Parse a unified Git diff string into a list of FileDiff objects."""
    files: list[FileDiff] = []
    current_file: FileDiff | None = None
    old_line = 0
    new_line = 0
    in_hunk = False

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            parts = raw_line.split()
            old_p = parts[2][2:] if len(parts) >= 3 and parts[2].startswith("a/") else ""
            new_p = parts[3][2:] if len(parts) >= 4 and parts[3].startswith("b/") else ""
            current_file = FileDiff(old_path=old_p, new_path=new_p)
            files.append(current_file)
            in_hunk = False
            continue

        if current_file is not None:
            if raw_line.startswith("new file mode "):
                current_file.status = "added"
                continue
            if raw_line.startswith("deleted file mode "):
                current_file.status = "deleted"
                continue
            if raw_line.startswith("rename from "):
                current_file.old_path = raw_line[12:].strip()
                current_file.status = "renamed"
                continue
            if raw_line.startswith("rename to "):
                current_file.new_path = raw_line[10:].strip()
                current_file.status = "renamed"
                continue
            if raw_line.startswith("Binary files ") and raw_line.endswith(" differ"):
                current_file.is_binary = True
                current_file.status = "binary"
                continue

        if raw_line.startswith("--- "):
            path = raw_line[4:].strip()
            path = path.removeprefix("a/")
            if current_file is None:
                current_file = FileDiff(old_path=path, new_path=path)
                files.append(current_file)
            else:
                current_file.old_path = path
            if path == "/dev/null":
                current_file.status = "added"
            continue

        if raw_line.startswith("+++ "):
            path = raw_line[4:].strip()
            path = path.removeprefix("b/")
            if current_file is None:
                current_file = FileDiff(old_path=path, new_path=path)
                files.append(current_file)
            else:
                current_file.new_path = path
            if path == "/dev/null":
                current_file.status = "deleted"
            continue

        hunk_match = _HUNK_RE.match(raw_line)
        if hunk_match:
            old_line = int(hunk_match.group(1))
            new_line = int(hunk_match.group(2))
            in_hunk = True
            continue

        if not in_hunk or current_file is None:
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            current_file.added_lines.append(
                DiffLine(line_number=new_line, content=raw_line[1:], kind="added")
            )
            new_line += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            current_file.removed_lines.append(
                DiffLine(line_number=old_line, content=raw_line[1:], kind="removed")
            )
            old_line += 1
        elif raw_line.startswith(" ") or raw_line == "":
            old_line += 1
            new_line += 1

    return files
