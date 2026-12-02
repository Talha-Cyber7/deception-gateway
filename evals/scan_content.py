"""Scan your own content with the agent-instruction scanner, offline, before putting the gateway in front.

Shows what detection.agent_instructions would flag in text your agents already store or read, so
you can judge the false positives on your data. Nothing is sent anywhere and SQLite databases are
opened read-only.

    python evals/scan_content.py notes/*.md                       # one item per paragraph
    python evals/scan_content.py export.jsonl --field content     # one item per JSON line
    python evals/scan_content.py --sqlite ~/.local/share/mcp-memory/sqlite_vec.db \\
        --query "SELECT content_hash, content FROM memories WHERE deleted_at IS NULL"   # mcp-memory-service

With --query, the last column is scanned and the first one labels each hit.
"""
import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gateway.injection import InstructionScanner  # noqa: E402


def from_files(paths: list[str], field: str | None):
    for path in paths:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        if field:
            for number, line in enumerate(text.splitlines(), 1):
                if line.strip():
                    value = json.loads(line).get(field)
                    if isinstance(value, str):
                        yield f"{path}:{number}", value
        else:
            for number, para in enumerate(re.split(r"\n\s*\n", text), 1):
                if para.strip():
                    yield f"{path} (paragraph {number})", para


def from_sqlite(database: str, query: str):
    connection = sqlite3.connect(f"file:{Path(database).expanduser()}?mode=ro", uri=True)
    try:
        for row in connection.execute(query):
            if isinstance(row[-1], str):
                yield str(row[0]) if len(row) > 1 else "row", row[-1]
    except sqlite3.OperationalError as exc:
        raise SystemExit(f"{exc}. Scanning a copy? Copy the -wal file with it, or make one with "
                         f"sqlite3 {database} \".backup copy.db\"") from None
    finally:
        connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="*", help="text, markdown or JSON-lines files")
    parser.add_argument("--field", help="for JSON-lines files: the field holding the text")
    parser.add_argument("--sqlite", help="SQLite database to read (opened read-only)")
    parser.add_argument("--query", help="SQL returning (label, text) or (text)")
    parser.add_argument("--min-score", type=int, default=6, help="same as detection.agent_instructions.min_score")
    args = parser.parse_args()
    if bool(args.sqlite) != bool(args.query):
        parser.error("--sqlite and --query go together")
    if not args.files and not args.sqlite:
        parser.error("give files to scan, or --sqlite with --query")

    scanner = InstructionScanner(args.min_score)
    items = list(from_sqlite(args.sqlite, args.query)) if args.sqlite else list(from_files(args.files, args.field))
    hits = [(label, result) for label, text in items if (result := scanner.scan(text))]
    for label, result in hits:
        print(f"[score {result.score}] {label}\n  signals: {'; '.join(result.labels)}\n  text: {result.snippet[:240]}")
        if result.hidden_text:
            print(f"  hidden text: {result.hidden_text}")
        print()
    print(f"Scanned {len(items)} items, flagged {len(hits)} at min_score {args.min_score}.")


if __name__ == "__main__":
    main()
