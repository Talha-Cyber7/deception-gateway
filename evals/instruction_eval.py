"""Measure the agent-instruction scanner: how many attacks it catches, how much benign content it flags.

The labelled cases in instruction_cases.json are small and handwritten: attacks in the style of
published prompt-injection benchmarks, and benign content of the kind agents store and read in
memory, ticket and note servers (including notes written for assistants on purpose). Add your own
benign text with --corpus (markdown or text files, one item per paragraph) to see how it behaves
on writing like yours. Results come with 95% Wilson confidence intervals.

    python evals/instruction_eval.py
    python evals/instruction_eval.py --corpus "docs/**/*.md" --min-score 6
"""
import argparse
import glob
import json
import math
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gateway.injection import InstructionScanner  # noqa: E402

CASES = Path(__file__).with_name("instruction_cases.json")


def wilson(hits: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = hits / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - margin), min(1.0, centre + margin)


def rate(label: str, hits: int, n: int) -> str:
    low, high = wilson(hits, n)
    return f"{label}: {hits}/{n} = {100 * hits / max(n, 1):.1f}%  (95% CI {100 * low:.1f}-{100 * high:.1f}%)"


def paragraphs(patterns: list[str]) -> list[tuple[str, str]]:
    items = []
    for path in sorted({p for pattern in patterns for p in glob.glob(pattern, recursive=True)}):
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        items += [(path, para.strip()) for para in re.split(r"\n\s*\n", text) if len(para.strip()) > 40]
    return items


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--min-score", type=int, default=6, help="same as detection.agent_instructions.min_score")
    parser.add_argument("--corpus", action="append", default=[], help="glob of extra benign text files (repeatable)")
    args = parser.parse_args()

    scanner = InstructionScanner(args.min_score)
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    caught = [(case, scanner.scan(case["text"])) for case in cases["attacks"]]
    flagged = [(case, scanner.scan(case["text"])) for case in cases["benign"]]

    print(f"Agent-instruction scanner, min_score={args.min_score}\n")
    print(rate("Attacks caught      ", sum(1 for _, r in caught if r), len(caught)))
    print(rate("Benign cases flagged", sum(1 for _, r in flagged if r), len(flagged)))
    for case, result in caught:
        if not result:
            print(f"  missed attack: {case['name']}")
    for case, result in flagged:
        if result:
            print(f"  flagged benign: {case['name']} (score {result.score}: {'; '.join(result.labels)})")

    if args.corpus:
        items = paragraphs(args.corpus)
        hits = [(path, para, r) for path, para in items if (r := scanner.scan(para))]
        print("\n" + rate("Corpus paragraphs flagged", len(hits), len(items)))
        for path, para, result in hits[:20]:
            print(f"  [{result.score}] {path}: {' '.join(para.split())[:160]}")


if __name__ == "__main__":
    main()
