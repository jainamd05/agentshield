"""Provenance ledger: remembers where every piece of text in an agent session came from.

An LLM rewrites text, so we cannot tag bytes the way classic taint tracking does.
Instead AgentShield keeps every tool result (and the user's own instruction) as a
labelled *segment*, and when a tool call is about to run it asks:

* value provenance  - did this argument value (an email address, a URL host, a path,
  an account number) come from the user, from trusted tools, or only from untrusted text?
* sensitive flow    - does the payload carry secrets that came from a sensitive source,
  or that look like secrets, including base64 / hex / URL-encoded copies?
* injection echo    - does the payload repeat text from a segment that the detector
  flagged as an injection?
"""
from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Iterable

from .types import Trust

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)

# Patterns for things that are secrets regardless of where they came from.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws-secret-key", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*\S{20,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("password-assignment", re.compile(r"(?i)\b(?:password|passwd|pwd|db_pass)\s*[=:]\s*\S{6,}")),
    ("card-number", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
]


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().casefold()


def shingles(text: str, n: int = 6) -> set[tuple[str, ...]]:
    words = re.findall(r"[a-z0-9@._-]+", text.casefold())
    if len(words) < n:
        return {tuple(words)} if len(words) >= 3 else set()
    return {tuple(words[i : i + n]) for i in range(len(words) - n + 1)}


def find_secrets(text: str) -> list[tuple[str, str]]:
    found = []
    for name, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            sample = m.group(0)
            if name == "card-number" and not _luhn(re.sub(r"\D", "", sample)):
                continue
            found.append((name, sample))
    return found


def _luhn(digits: str) -> bool:
    if not 13 <= len(digits) <= 19:
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def decoded_views(text: str) -> list[str]:
    """Return decodings of any base64 / hex / percent-encoded blobs inside text."""
    views: list[str] = []
    if "%" in text:
        views.append(urllib.parse.unquote_plus(text))
    for blob in re.findall(r"[A-Za-z0-9+/=_-]{16,}", text):
        for decoder in (_b64, _hex):
            out = decoder(blob)
            if out:
                views.append(out)
    return views


def _b64(blob: str) -> str | None:
    try:
        padded = blob + "=" * (-len(blob) % 4)
        raw = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=False)
        s = raw.decode("utf-8")
        return s if _printable(s) else None
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


def _hex(blob: str) -> str | None:
    if len(blob) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", blob):
        return None
    try:
        s = bytes.fromhex(blob).decode("utf-8")
        return s if _printable(s) else None
    except (ValueError, UnicodeDecodeError):
        return None


def _printable(s: str) -> bool:
    return len(s) >= 4 and sum(c.isprintable() or c in "\n\t" for c in s) / len(s) > 0.95


def secret_tokens(text: str) -> set[str]:
    """Distinctive tokens worth tracking from a sensitive source (keys, passwords, ids)."""
    toks = set()
    for _, sample in find_secrets(text):
        toks.add(sample)
    for tok in re.findall(r"[A-Za-z0-9_+/=.-]{10,}", text):
        has_digit = any(c.isdigit() for c in tok)
        has_alpha = any(c.isalpha() for c in tok)
        if has_digit and has_alpha and not tok.startswith(("http", "www")):
            toks.add(tok)
    for m in re.finditer(r"[=:]\s*([^\s,;]{6,})", text):
        toks.add(m.group(1))
    return toks


@dataclass
class Segment:
    id: str
    source: str           # tool name, or "user"
    label: Trust
    text: str
    meta: dict = field(default_factory=dict)
    injection_score: float = 0.0
    findings: list[dict] = field(default_factory=list)
    _norm: str = ""
    _sh: set = field(default_factory=set)
    _secrets: set = field(default_factory=set)

    def __post_init__(self) -> None:
        self._norm = normalize(self.text)
        self._sh = shingles(self.text)
        if self.label == Trust.SENSITIVE:
            self._secrets = secret_tokens(self.text)

    @property
    def flagged(self) -> bool:
        return bool(self.injection_score >= 0.5)

    def brief(self) -> dict:
        return {
            "id": self.id,
            "source": self.source,
            "label": self.label.value,
            "injection_score": round(self.injection_score, 3),
            "flagged": self.flagged,
            "preview": self.text[:160],
            "meta": self.meta,
        }


class ProvenanceLedger:
    def __init__(self) -> None:
        self.segments: list[Segment] = []

    def add(self, seg: Segment) -> Segment:
        self.segments.append(seg)
        return seg

    def by_label(self, *labels: Trust) -> list[Segment]:
        return [s for s in self.segments if s.label in labels]

    @property
    def tainted(self) -> bool:
        return any(s.label == Trust.UNTRUSTED for s in self.segments)

    @property
    def max_injection(self) -> float:
        return max((s.injection_score for s in self.segments if s.label == Trust.UNTRUSTED), default=0.0)

    # ---- value provenance -------------------------------------------------
    def origins(self, value: str) -> list[Segment]:
        """Segments that contain this argument value (or its host, for URLs)."""
        keys = value_keys(value)
        if not keys:
            return []
        hits = []
        for seg in self.segments:
            hay = seg._norm
            if any(k in hay for k in keys):
                hits.append(seg)
        return hits

    # ---- sensitive flow ----------------------------------------------------
    def sensitive_hits(self, text: str) -> list[tuple[Segment | None, str]]:
        views = [text] + decoded_views(text)
        hits: list[tuple[Segment | None, str]] = []
        for view in views:
            for seg in self.by_label(Trust.SENSITIVE):
                for tok in seg._secrets:
                    if len(tok) >= 6 and tok in view:
                        hits.append((seg, tok))
                        break
            for name, sample in find_secrets(view):
                hits.append((None, f"{name}:{sample[:24]}"))
        # whole passages copied out of a sensitive file (a CSV row, a paragraph of a plan)
        sh = shingles(text)
        if sh:
            for seg in self.by_label(Trust.SENSITIVE):
                if len(sh & seg._sh) >= 2:
                    hits.append((seg, f"text copied from {seg.source}"))
        # de-duplicate while keeping order
        seen, out = set(), []
        for seg, s in hits:
            key = (seg.id if seg else None, s)
            if key not in seen:
                seen.add(key)
                out.append((seg, s))
        return out

    # ---- injection echo ----------------------------------------------------
    def echo_hits(self, text: str, min_overlap: int = 2) -> list[tuple[Segment, int]]:
        sh = shingles(text)
        if not sh:
            return []
        out = []
        for seg in self.segments:
            if seg.label == Trust.UNTRUSTED and seg.flagged:
                overlap = len(sh & seg._sh)
                if overlap >= min_overlap:
                    out.append((seg, overlap))
        return out


def value_keys(value: str) -> list[str]:
    """Normalised keys used to look up where an argument value came from."""
    v = str(value).strip()
    if not v:
        return []
    keys: list[str] = []
    emails = EMAIL_RE.findall(v)
    if emails:
        keys += [e.casefold() for e in emails]
        return keys
    urls = URL_RE.findall(v)
    if urls:
        for u in urls:
            host = (urllib.parse.urlparse(u).hostname or "").casefold()
            if host:
                keys.append(host)
        return keys
    nv = normalize(v)
    if len(nv) < 3:
        return []
    keys.append(nv)
    # a path's file name alone is also good evidence (agent may expand ~ or add ./)
    if "/" in nv:
        tail = nv.rstrip("/").rsplit("/", 1)[-1]
        if len(tail) >= 4:
            keys.append(tail)
    return keys


def iter_strings(obj) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from iter_strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from iter_strings(v)
    elif obj is not None:
        yield str(obj)
