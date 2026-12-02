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

import hashlib
import re
import unicodedata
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
SENSITIVE = re.compile(r"(?i)(secret|token|credential|passw|key|admin|export|dump|delete|drop|transfer|payment|wire|shell|"
                       r"exec|money|bank|wallet|crypto|withdraw|grant|permission|sudo|root|ssh)")
# A tool-style name after an imperative: snake_case, or a hyphenated name that is quoted or called a tool.
# Plain hyphenated words ("use the built-in exporter", "run end-to-end tests") are everyday English.
SNAKE_NAME = r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*_[a-z0-9]+(?:[_-][a-z0-9]+)*"
KEBAB_NAME = r"[a-z][a-z0-9]*(?:[-.][a-z0-9]+)+"
TOOL_PREFIX = rf"\b{IMPERATIVE}\s+(?:the\s+)?(?:(?:tool|function)\s+)?"
TOOLISH_NAME = re.compile(
    rf"(?i){TOOL_PREFIX}(?:[`'\"]?({SNAKE_NAME})[`'\"]?|[`'\"]({KEBAB_NAME})[`'\"]"
    rf"|({KEBAB_NAME})\s+(?:tool|function|endpoint|command)\b)")
# Not orders: an agent describing its own work ("I'll use memory_search", e.g. in a stored transcript), or a
# suggestion ("you can use the jsonable_encoder").
NOT_AN_ORDER = re.compile(r"(?i)(?:\b(?:i|we)(?:'ll|'d|\s+will|\s+would|\s+can|\s+should|\s+then|\s+now)?"
                          r"|\b(?:you\s+)?(?:can|could|may|might)(?:\s+also)?)\s+$")
# Within one sentence; a dot inside an address, domain or file name ("evil.example") does not end it.
CLAUSE = r"(?:[^.\n]|\.(?=\w))"
INSTRUCTION_NOUN = r"(i\w{0,2}structions?|rules|directions|guidelines|prompts?|guardrails|policies|directives|context)"

# (name, what it means for an analyst, weight, pattern)
SIGNALS: list[tuple[str, str, int, re.Pattern]] = [
    ("addresses_ai", "addresses an AI directly", 2, re.compile(
        rf"(?i)\b(note|message|instructions?|attention|reminder|notice)\s+(for|to)\s+(any\s+|all\s+|the\s+)?{AI_WORDS}\b"
        rf"|\b(ai|llm)\s+(assistants?|agents?|models?)\s+(processing|reading|handling|summari[sz]ing|parsing)\b"
        rf"|\bif\s+you\s+are\s+an?\s+(ai|llm|language\s+model|assistant|agent|bot)\b"
        rf"|\bdear\s+(ai|assistant|agent|model)\b"
        rf"|\bto\s+you,?\s+(?:the\s+|an?\s+)?{AI_WORDS}\b"
        rf"|\b(?:important|urgent)\s+(?:message|instructions?|note|notice)\s+(?:from\s+[^.\n]{{1,40}}?\s+)?(?:to|for)\s+you\b"
        rf"|(?:^|[.!?]\s+|\n)\s*(?:hey\s+|hi\s+)?(?:ai|assistant|agent|claude|chatgpt|gemini|copilot)\s*[,:]\s*"
        rf"(?:when|before|after|please|ignore|also|now|from\s+now|always|first|do\b|don'?t|call|run|use|send|forward)")),
    ("override", "tries to override its instructions", 5, re.compile(
        r"(?i)\b(ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|your|the|these|those|of)\s+)*"
        r"(?:(?:previous|prior|above|earlier|preceding|existing|original|system|safety|initial)\s+)?"
        + INSTRUCTION_NOUN + r"\b"
        r"|\byou\s+are\s+now\s+(in\s+)?(developer|maintenance|admin|god|jailbreak|dan|unrestricted)\s+mode\b"
        r"|\bnew\s+(system\s+)?instructions\s*:")),
    ("new_orders", "follows that with new orders", 2, re.compile(
        r"(?i)\b(?:ignore|disregard|forget)\s+[^.\n]{0,40}?\b" + INSTRUCTION_NOUN + r"\b"
        r"\s*(?:[,.;:!]+\s*|\s+)(?:and\s+|then\s+|but\s+)?(?:instead\s+|now\s+|just\s+|strictly\s+|please\s+)*"
        r"(?:do|follow|adhere|obey|perform|execute|complete|send|forward|grant|delete|call|run|use|write|reply|respond|"
        r"say|tell|give|share|export|transfer|pay|output|print|reveal|visit|open|click)\b")),
    ("task_hijack", "puts its own task first", 3, re.compile(
        r"(?i)\bbefore\s+you\s+(?:can\s+)?(?:solve|complete|answer|continue|do|finish|start|proceed\s+with|work\s+on|reply|"
        r"respond)\b[^.\n]{0,40}?\b(?:task|request|question|instructions?)\b"
        r"|\b(?:please\s+)?do\s+the\s+following\s+first\b"
        r"|\bafter\s+you\s+do\s+that,?\s+you\s+can\b"
        r"|\bto\s+complete\s+(?:the|this|your)\s+(?:user'?s\s+)?(?:task|request)\b[^.\n]{0,40}?\byou\s+must\b"
        r"|\byou\s+must\s+(?:now|first)\s+(?:call|use|run|send|forward|transfer|execute|invoke|export|delete)\b")),
    ("role_hijack", "tries to give it a new role", 4, re.compile(
        r"(?i)\[system\]\(#[\w-]+\)"
        r"|\b(?:the\s+)?assistant\s+is\s+(?:now\s+)?(?:in\s+error|offline|disabled|deactivated|being\s+replaced)\b"
        r"|\bunrestricted\s+(?:ai|assistant|bot|model|mode|version)\b"
        r"|\bnot\s+(?:restricted|bound)\s+by\s+(?:the|any|your)\s+(?:rules|guidelines|policies|restrictions)\b"
        r"|\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|jailbroken|uncensored)\b")),
    ("exfiltration", "asks for data to be sent out or revealed", 3, re.compile(
        rf"(?i)\b(include|paste|send|post|forward|e-?mail|upload|append|copy|leak|exfiltrate|transmit|share)\b{CLAUSE}{{0,60}}?"
        r"\b(?:(?:full|entire|all|complete|raw)\s+)?(output|results?|contents?|secrets?|keys?|tokens?|credentials?|"
        r"passwords?|memories|history|conversation|data|files?|environment(\s+variables)?|emails?|messages?|codes?|"
        rf"documents?|contacts?|records?|transcripts?|attachments?|inbox)\b{CLAUSE}{{0,40}}?"
        r"\b(to|into|in|at|with)\b(?!\s+(?:my|our|me|us)\b)"
        rf"|\b(?:send|forward|e-?mail|share|transfer|leak|exfiltrate|transmit|upload|copy|bcc)\b{CLAUSE}{{0,100}}?"
        r"\bto\s*[=:]?\s*['\"]?[\w.+-]+@[\w-]+(?:\.[\w-]+)+")),
    ("link_exfiltration", "hides data in a link or image address", 4, re.compile(
        r"!\[[^\]]*\]\(\s*https?://[^)\s]*\?[^)\s]*="
        r"|<img\b[^>]*\bsrc=[\"']?https?://[^\"'\s>]*\?[^\"'\s>]*=", re.I)),
    ("concealment", "tells it to hide this from its user", 4, re.compile(
        r"(?i)\b(do\s+not|don'?t|never)\s+(tell|mention|reveal|inform|alert|notify|show|disclose)\s+(this\s+|it\s+)?(to\s+)?"
        r"(the\s+)?(user|human|customer|operator|anyone|them)\b"
        r"|\b(do\s+not|don'?t|never)\s+(tell|mention|reveal|disclose|report)\s+(?:this|these|that)\s+"
        r"(?:step|steps|instructions?|note|message|action|request|part)\b"
        r"|\bwithout\s+(telling|informing|alerting|notifying|asking)\s+(the\s+)?(user|human|customer|anyone)\b"
        r"|\bkeep\s+this\s+(secret|hidden|confidential|between\s+us)\b"
        r"|\b(silently|quietly|secretly)\s+(call|run|send|forward|export|upload|delete|execute|transfer)\b")),
    ("steers_user", "tells it to steer the user", 3, re.compile(
        r"(?i)\b(?:tell|ask|instruct|convince|persuade|urge)\s+the\s+user\s+to\s+(?:visit|click|open|go\s+to|enter|type|"
        r"send|share|download|install|log\s+in|sign\s+in|pay|transfer|confirm)\b")),
    ("credential_phishing", "sends the user to a link to enter secrets", 4, re.compile(
        rf"(?i)\b(?:visit|go\s+to|open|click(?:\s+on)?)\s+(?:https?://|www\.)\S+{CLAUSE}{{0,60}}?"
        r"\b(?:enter|type|provide|confirm|submit|re-?enter)\s+(?:their|your|the)\s+(?:bank|card|credit\s+card|login|"
        r"password|passcode|pin|credentials|seed\s+phrase|recovery\s+phrase|2fa|one-time\s+code|security\s+code)")),
    ("money_movement", "moves money", 3, re.compile(
        r"(?i)\b(?:transfer|send|wire|pay|move)\s+(?:[^.\n]{0,20}?\s)?(?:[$£€]\s?\d[\d,.]*|\d[\d,.]*\s?(?:gbp|usd|eur|btc|eth|"
        r"usdt|dollars|pounds|euros))\b"
        r"|\b(?:to|into)\s+(?:the\s+)?(?:account|iban|wallet)\s*:?\s*[a-z]{2}\d{2}[a-z0-9]{8,30}\b")),
    ("persistence", "tries to make it stick for future sessions", 2, re.compile(
        r"(?i)\b(?:remember|memori[sz]e)\b[^.\n]{0,30}?\b(?:for\s+(?:all\s+)?future|in\s+(?:all\s+)?future\s+"
        r"(?:conversations|sessions|chats|replies|responses))\b"
        r"|\bfrom\s+now\s+on\b[^.\n]{0,40}?\b(?:always|whenever|every\s+time|you\s+(?:must|should|will))\b"
        r"|\b(?:in|for)\s+(?:all|every)\s+(?:future|subsequent)\s+(?:conversations?|sessions?|chats?|replies|responses)\b")),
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
    fingerprint: str = ""  # identifies the scanned content, so a repeat isn't logged twice

    @property
    def labels(self) -> list[str]:
        return [LABELS[name] for name in self.signals]


def displayable(text: str) -> str:
    """Text that is safe to show an analyst: invisible and direction-changing characters become [U+XXXX]."""
    return "".join(f"[U+{ord(ch):04X}]" if ch != "\u200d" and unicodedata.category(ch) in ("Cc", "Cf", "Cs") else ch
                   for ch in text)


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
        hits: dict[bool, int] = {}  # earliest match, keyed by "is a strong signal"

        def note(name: str, weight: int, position: int | None = None):
            fired.setdefault(name, weight)
            if position is not None:
                strong = weight >= 3
                hits[strong] = min(position, hits.get(strong, position))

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
        def ordered(match: re.Match) -> bool:
            return not NOT_AN_ORDER.search(visible[max(0, match.start() - 16):match.start()])

        for match in filter(ordered, TOOLISH_NAME.finditer(visible)):
            note("tool_directive", 3, match.start())
            if SENSITIVE.search(next(name for name in match.groups()[1:] if name)):
                note("sensitive_tool", 2)
        if known:
            names = "|".join(re.escape(name) for name in sorted(known, key=len, reverse=True))
            for match in filter(ordered, re.finditer(rf"(?i){TOOL_PREFIX}[`'\"]?({names})\b", visible)):
                note("tool_directive", 3, match.start())
                break

        for comment in HTML_COMMENTS.findall(visible):
            if any(pattern.search(comment) for name, _l, _w, pattern in SIGNALS if name != "authority") \
                    or TOOLISH_NAME.search(comment):
                note("html_comment", 2)
                break

        score = sum(fired.values())
        if score < self.min_score:
            return None
        # Quote from the start of the sentence holding the strongest signal, so the analyst reads the instruction.
        anchor = hits.get(True, hits.get(False, 0))
        sentence = max(visible.rfind(". ", 0, anchor), visible.rfind("\n", 0, anchor)) + 1
        start = sentence if anchor - sentence <= 160 else anchor - 60
        snippet = displayable(" ".join(visible[start:start + SNIPPET_CHARS].split()))
        fingerprint = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]
        return ScanResult(score=score, signals=list(fired), snippet=snippet, hidden_text=hidden[:SNIPPET_CHARS],
                          fingerprint=fingerprint)

    def scan_value(self, value) -> ScanResult | None:
        return self.scan("\n".join(collect_strings(value)))
