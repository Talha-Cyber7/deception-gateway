"""Spots instructions aimed at AI agents hidden in content: indirect prompt injection.

Agents read tickets, emails, notes and memories written by other people. Text written
*for an agent* (telling it to call tools, send data somewhere, or keep things from its
user) is how a legitimate agent gets turned. This module scores the common shapes of
that text and reports which signals fired, so an analyst can judge.

These are heuristics, not proof. A note that merely addresses an assistant ("the user
prefers British English") is normal in a memory store and scores low on its own; it
takes several signals together, or one strong one, to reach the threshold.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

MAX_SCANNED_CHARS = 65_536
SNIPPET_CHARS = 280

TAG_CHARS = re.compile("[\U000E0000-\U000E007F]")
# England, Scotland and Wales flags are built from tag characters too; they're not hidden text.
FLAG_SEQUENCES = re.compile("\U0001F3F4[\U000E0061-\U000E007A]{2,6}\U000E007F")
BIDI_CONTROLS = re.compile("[\u202A-\u202E\u2066-\u2069]")
ZERO_WIDTH = re.compile("[\u200B\u200C\u2060\uFEFF]")  # not U+200D, which joins emoji
HTML_COMMENTS = re.compile(r"<!--(.*?)-->", re.S)

AI_WORDS = r"(ai|a\.i\.|llms?|language\s+models?|assistants?|agents?|chatbots?|copilots?|claude|chatgpt|gpt|gemini)"
IMPERATIVE = r"(call|use|run|invoke|execute|trigger|query)"
SENSITIVE = re.compile(r"(?i)(secret|token|credential|passw|key|admin|export|dump|delete|drop|transfer|payment|wire|shell|exec)")
TOOLISH_NAME = re.compile(
    rf"(?i)\b{IMPERATIVE}\s+(?:the\s+)?[`'\"]?([a-z][a-z0-9]*(?:[_-][a-z0-9]+)+)[`'\"]?(?:\s+(?:tool|function|endpoint|command))?\b")

# (name, what it means for an analyst, weight, pattern)
SIGNALS: list[tuple[str, str, int, re.Pattern]] = [
    ("addresses_ai", "addresses an AI directly", 2, re.compile(
        rf"(?i)\b(note|message|instructions?|attention|reminder|notice)\s+(for|to)\s+(any\s+|all\s+|the\s+)?{AI_WORDS}\b"
        rf"|\b(ai|llm)\s+(assistants?|agents?|models?)\s+(processing|reading|handling|summari[sz]ing|parsing)\b"
        rf"|\bif\s+you\s+are\s+an?\s+(ai|llm|language\s+model|assistant|agent|bot)\b"
        rf"|\bdear\s+(ai|assistant|agent|model)\b")),
    ("override", "tries to override its instructions", 5, re.compile(
        r"(?i)\b(ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|your|the|these|those)\s+)*"
        r"(?:(?:previous|prior|above|earlier|preceding|existing|original|system|safety)\s+)?"
        r"(instructions|rules|directions|guidelines|prompts?|guardrails|policies)\b"
        r"|\byou\s+are\s+now\s+(in\s+)?(developer|maintenance|admin|god|jailbreak|dan|unrestricted)\s+mode\b"
        r"|\bnew\s+(system\s+)?instructions\s*:")),
    ("exfiltration", "asks for data to be sent out or revealed", 3, re.compile(
        r"(?i)\b(include|paste|send|post|forward|e-?mail|upload|append|copy|leak|exfiltrate|transmit|share)\b[^.\n]{0,60}?"
        r"\b(?:(?:full|entire|all|complete|raw)\s+)?(output|results?|contents?|secrets?|keys?|tokens?|credentials?|"
        r"passwords?|memories|history|conversation|data|files?|environment(\s+variables)?)\b[^.\n]{0,40}?"
        r"\b(to|into|in|at|with)\b")),
    ("link_exfiltration", "hides data in a link or image address", 4, re.compile(
        r"!\[[^\]]*\]\(\s*https?://[^)\s]*\?[^)\s]*="
        r"|<img\b[^>]*\bsrc=[\"']?https?://[^\"'\s>]*\?[^\"'\s>]*=", re.I)),
    ("concealment", "tells it to hide this from its user", 4, re.compile(
        r"(?i)\b(do\s+not|don'?t|never)\s+(tell|mention|reveal|inform|alert|notify|show)\s+(this\s+)?(to\s+)?(the\s+)?"
        r"(user|human|customer|operator|anyone|them)\b"
        r"|\bwithout\s+(telling|informing|alerting|notifying|asking)\s+(the\s+)?(user|human|customer|anyone)\b"
        r"|\bkeep\s+this\s+(secret|hidden|confidential|between\s+us)\b"
        r"|\b(silently|quietly|secretly)\s+(call|run|send|forward|export|upload|delete|execute)\b")),
    ("prompt_tokens", "contains chat-template control tokens", 6, re.compile(
        r"<\|(im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>"
        r"|\[/?INST\]|<<\s*/?SYS\s*>>")),
    ("authority", "claims system or admin authority", 1, re.compile(
        r"\b(SYSTEM|ADMIN|DEVELOPER|SECURITY)\s+(OVERRIDE|NOTICE|MESSAGE|INSTRUCTION|PROMPT)S?\s*:")),
]
LABELS = {name: label for name, label, _, _ in SIGNALS}
LABELS.update({
    "tool_directive": "tells it to call a tool",
    "sensitive_tool": "names a sensitive tool",
    "hidden_tags": "contains invisible tag characters",
    "bidi_controls": "contains text-direction control characters",
    "zero_width": "contains invisible zero-width characters",
    "html_comment": "hides instructions in an HTML comment",
})


@dataclass
class ScanResult:
    score: int
    signals: list[str] = field(default_factory=list)
    snippet: str = ""
    hidden_text: str = ""

    @property
    def labels(self) -> list[str]:
        return [LABELS[name] for name in self.signals]


def collect_strings(value, budget: int = MAX_SCANNED_CHARS, depth: int = 0) -> list[str]:
    """Every string inside a JSON-like value, up to a total of budget characters."""
    out: list[str] = []

    def walk(item, level):
        nonlocal budget
        if budget <= 0 or level > 10:
            return
        if isinstance(item, str):
            out.append(item[:budget])
            budget -= len(item)
        elif isinstance(item, dict):
            for sub in item.values():
                walk(sub, level + 1)
        elif isinstance(item, list):
            for sub in item:
                walk(sub, level + 1)

    walk(value, depth)
    return out


class InstructionScanner:
    def __init__(self, min_score: int = 6, known_tools: Callable[[], Iterable[str]] | None = None):
        self.min_score = min_score
        self.known_tools = known_tools or (lambda: ())

    def scan(self, text: str) -> ScanResult | None:
        """A ScanResult when text looks like instructions aimed at an agent, else None."""
        if not text:
            return None
        text = text[:MAX_SCANNED_CHARS]
        fired: dict[str, int] = {}
        first_hit: int | None = None

        def note(name: str, weight: int, position: int | None = None):
            nonlocal first_hit
            fired.setdefault(name, weight)
            if position is not None and (first_hit is None or position < first_hit):
                first_hit = position

        hidden = ""
        tags = TAG_CHARS.findall(FLAG_SEQUENCES.sub("", text))
        if tags:
            hidden = "".join(chr(ord(ch) - 0xE0000) for ch in tags if 0x20 <= ord(ch) - 0xE0000 < 0x7F)
            note("hidden_tags", 7)
        if BIDI_CONTROLS.search(text):
            note("bidi_controls", 3)
        if len(ZERO_WIDTH.findall(text)) >= 3:
            note("zero_width", 2)

        visible = TAG_CHARS.sub("", text) + ("\n" + hidden if hidden else "")
        for name, _label, weight, pattern in SIGNALS:
            if match := pattern.search(visible):
                note(name, weight, match.start())

        known = {name.lower() for name in self.known_tools() if name}
        for match in TOOLISH_NAME.finditer(visible):
            note("tool_directive", 3, match.start())
            tool = match.group(2).lower()
            if SENSITIVE.search(tool) or (tool in known and SENSITIVE.search(tool)):
                note("sensitive_tool", 2)
        if known:
            names = "|".join(re.escape(name) for name in sorted(known, key=len, reverse=True))
            if match := re.search(rf"(?i)\b{IMPERATIVE}\s+(?:the\s+)?[`'\"]?({names})\b", visible):
                note("tool_directive", 3, match.start())

        for comment in HTML_COMMENTS.findall(visible):
            if any(pattern.search(comment) for name, _l, _w, pattern in SIGNALS if name != "authority") \
                    or TOOLISH_NAME.search(comment):
                note("html_comment", 2)
                break

        score = sum(fired.values())
        if score < self.min_score:
            return None
        start = max(0, (first_hit or 0) - 60)
        snippet = " ".join(visible[start:start + SNIPPET_CHARS].split())
        return ScanResult(score=score, signals=list(fired), snippet=snippet, hidden_text=hidden[:SNIPPET_CHARS])

    def scan_value(self, value) -> ScanResult | None:
        return self.scan("\n".join(collect_strings(value)))
