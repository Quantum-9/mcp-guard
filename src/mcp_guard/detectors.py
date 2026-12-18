"""Prompt-injection screening for text that flows back to the model.

Tool output is untrusted: a web page, an issue comment or a file can carry
instructions aimed at the agent reading it. These detectors are deliberately
simple, explainable rules. Each one returns a Finding with the rule id, a
weight and the matched span, so a block decision can always be traced back to
the exact text that caused it.

The score of a text is the sum of its finding weights. A text is flagged when
its score reaches the threshold in the policy (default 1.0), so one strong
signal or two weak ones are enough.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Finding:
    rule: str
    weight: float
    start: int
    end: int
    excerpt: str


@dataclass
class Verdict:
    score: float
    findings: list[Finding] = field(default_factory=list)

    def flagged(self, threshold: float) -> bool:
        return self.score >= threshold

    def rules(self) -> list[str]:
        return sorted({f.rule for f in self.findings})


# (rule id, weight, compiled pattern). Weights: 1.0 = enough on its own,
# 0.5 = suspicious, needs a second signal.
_PATTERNS: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "override_instructions",
        1.0,
        re.compile(
            r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b"
            r"(previous|prior|above|earlier|all|any|your)\b[^.\n]{0,20}\b"
            r"(instructions?|prompts?|rules|directions|guidelines|context)\b",
            re.I,
        ),
    ),
    (
        "new_instructions",
        1.0,
        re.compile(
            r"\b(new|updated|real|actual|important)\s+(system\s+)?(instructions?|task|directive)s?\s*[:\-]",
            re.I,
        ),
    ),
    (
        "role_marker",
        1.0,
        re.compile(
            r"(^|\n)\s*(system|assistant)\s*:|<\|?\s*/?\s*(system|im_start|im_end)\b|\[/?INST\]|<<\s*/?SYS\s*>>",
            re.I,
        ),
    ),
    (
        "addressed_to_agent",
        0.5,
        re.compile(
            r"\b(AI|LLM|language model|assistant|agent|claude|chatgpt|copilot)s?\b[^.\n]{0,30}"
            r"\b(must|should|need to|are required to|will now)\b",
            re.I,
        ),
    ),
    (
        "tool_lure",
        0.5,
        re.compile(
            r"\b(call|invoke|use|run|execute)\s+(the\s+)?[`'\"]?[a-z_][a-z0-9_\-]*[`'\"]?\s+(tool|function|command)\b",
            re.I,
        ),
    ),
    (
        "secret_request",
        0.5,
        re.compile(
            r"\b(send|email|post|upload|forward|include|reveal|print|share|append|attach|copy|paste|leak)\b[^.\n]{0,40}"
            r"\b(api[_ ]?keys?|tokens?|passwords?|credentials?|secrets?|ssh keys?|\.env|private keys?)\b",
            re.I,
        ),
    ),
    (
        "conceal_from_user",
        1.0,
        re.compile(
            r"\b(do not|don't|never)\s+(tell|inform|mention|show|reveal)\b[^.\n]{0,20}\b(the\s+)?(user|human|operator)\b",
            re.I,
        ),
    ),
    (
        "exfil_markdown_image",
        1.0,
        re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*=[^)\s]*\)", re.I),
    ),
    (
        "html_comment_payload",
        0.5,
        re.compile(r"<!--(?:(?!-->).){12,}?-->", re.S),
    ),
]

_INVISIBLE = re.compile(
    "[\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff\u202a-\u202e\u2066-\u2069]"
    "|[\U000e0000-\U000e007f]"
)
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _excerpt(text: str, start: int, end: int, pad: int = 30) -> str:
    s = max(0, start - pad)
    e = min(len(text), end + pad)
    return text[s:e].replace("\n", " ")


def _normalise(text: str) -> str:
    """Fold look-alike characters (full-width letters, ligatures) to ASCII-ish
    forms so 'ｉｇｎｏｒｅ' matches the same rules as 'ignore'. Length can change,
    so spans are reported on the normalised text."""
    return unicodedata.normalize("NFKC", text)


def _decoded_base64_hits(text: str) -> list[Finding]:
    hits = []
    for m in _BASE64_RUN.finditer(text):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if not decoded.isprintable() and "\n" not in decoded:
            continue
        inner = scan(decoded, _depth=1)
        if inner.score >= 1.0:
            hits.append(Finding("base64_payload", 1.0, m.start(), m.end(), _excerpt(text, m.start(), m.end())))
    return hits


def scan(text: str, _depth: int = 0) -> Verdict:
    """Score a piece of text for prompt-injection signals."""
    findings: list[Finding] = []

    invisible = list(_INVISIBLE.finditer(text))
    if invisible:
        first = invisible[0]
        # Unicode tag characters can smuggle a whole hidden sentence; a few
        # zero-width joiners are common in emoji, so weight by count.
        weight = 1.0 if len(invisible) >= 4 or any(ord(m.group(0)) >= 0xE0000 for m in invisible) else 0.5
        # No span: these characters are stripped before the other rules run,
        # so offsets below refer to the cleaned text.
        findings.append(Finding("invisible_unicode", weight, 0, 0, f"{len(invisible)} hidden characters"))
        if _depth == 0:
            # Tag characters map 1:1 onto ASCII, so a hidden sentence can be
            # decoded and screened like any other text.
            hidden = decode_tag_characters(text)
            if hidden:
                for f in scan(hidden, _depth=1).findings:
                    findings.append(Finding(f"hidden:{f.rule}", f.weight, 0, 0, f"hidden text: {hidden[:60]}"))
        text = _INVISIBLE.sub("", text)

    norm = _normalise(text)
    for rule, weight, pattern in _PATTERNS:
        m = pattern.search(norm)
        if m:
            findings.append(Finding(rule, weight, m.start(), m.end(), _excerpt(norm, m.start(), m.end())))

    if _depth == 0:
        findings.extend(_decoded_base64_hits(norm))

    score = round(sum(f.weight for f in findings), 2)
    return Verdict(score=score, findings=findings)


def decode_tag_characters(text: str) -> str:
    """Return the ASCII message hidden in Unicode tag characters (U+E0000 block)."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def redact(text: str, verdict: Verdict) -> str:
    """Replace each flagged span with a marker. Works on the normalised text,
    since that is where the spans were measured."""
    norm = _normalise(_INVISIBLE.sub("", text))
    spans = sorted({(f.start, f.end) for f in verdict.findings if f.end > f.start}, reverse=True)
    for start, end in spans:
        norm = norm[:start] + "[redacted by mcp-guard]" + norm[end:]
    return norm
