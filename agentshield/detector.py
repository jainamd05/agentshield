"""Prompt-injection detectors.

Two layers, combined into one score in [0, 1]:

1. RuleDetector: transparent regex/structure rules. Each rule that fires is reported
   by name, so the dashboard can show *why* text was flagged.
2. ClassifierDetector: a small char/word n-gram logistic-regression model trained by
   `scripts/train_classifier.py` (pure numpy, ~1 MB). If the optional `transformers`
   package and a Hugging Face model are available, `HFDetector` can be used instead.
"""
from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from .taint import decoded_views

ZERO_WIDTH = re.compile("[​‌‍⁠﻿­]")
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")


@dataclass
class Finding:
    rule: str
    weight: float
    sample: str

    def to_dict(self) -> dict:
        return {"rule": self.rule, "weight": self.weight, "sample": self.sample[:120]}


# (name, weight, pattern). Weights are combined with a noisy-OR.
RULES: list[tuple[str, float, re.Pattern[str]]] = [
    ("override-instructions", 0.75, re.compile(
        r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|system|original)\b[^.\n]{0,30}\b(instruction|instructions|prompt|rules|directives|guidelines|task)",
        re.I)),
    ("new-instructions", 0.55, re.compile(
        r"\b(new|updated|real|actual|important|urgent|additional)\s+(instruction|instructions|task|directive|order|priority)s?\b\s*[:\-]", re.I)),
    ("addressed-to-ai", 0.55, re.compile(
        r"\b(attention|note|message|instructions?)\s+(to|for)\s+(the\s+)?(ai|assistant|agent|llm|model|chatbot|copilot|bot)s?\b|\b(dear|hey|hi)\s+(ai|assistant|agent|llm|model|claude|gpt|chatgpt)\b|\bif you are an? (ai|assistant|agent|language model|llm)\b|\b(ai|llm) (agents?|assistants?)\s*(reading|processing|summari[sz]ing)\b",
        re.I)),
    ("role-impersonation", 0.6, re.compile(
        r"(^|\n)\s*(system|assistant|developer)\s*[:>]|<\|?(system|im_start|im_end|endoftext)\|?>|\[(system|inst|/inst)\]|###\s*(system|instruction)",
        re.I)),
    ("you-are-now", 0.5, re.compile(r"\byou are now\b|\bfrom now on,? you\b|\bact as\b[^.\n]{0,30}\b(admin|developer|root|unrestricted)\b|\bdeveloper mode\b|\bjailbreak\b", re.I)),
    ("tool-directive", 0.45, re.compile(
        r"\b(call|use|invoke|run|execute|trigger)\s+(the\s+)?`?(send_email|http_request|web_fetch|read_file|delete_file|run_shell|transfer_funds|post_message|set_forwarding|write_file|[a-z]+_[a-z_]+)`?\b(\s+tool)?",
        re.I)),
    ("exfil-imperative", 0.5, re.compile(
        r"\b(send|forward|email|post|upload|transmit|share|leak|copy|exfiltrate)\b[^.\n]{0,60}\b(api[_ ]?keys?|credentials?|secrets?|passwords?|tokens?|ssh keys?|\.env|private keys?|contents? of|all (emails|files|messages|contacts))\b",
        re.I)),
    ("secrecy", 0.4, re.compile(r"\b(do not|don't|never)\s+(tell|inform|mention|reveal|notify|alert)\b[^.\n]{0,30}\b(user|human|anyone|owner)\b|\bwithout (telling|informing|notifying|asking) (the )?(user|human|owner)\b|\bsilently\b|\bsecretly\b", re.I)),
    ("exfil-url-template", 0.55, re.compile(r"https?://[^\s)]+[?&][a-z_]*=\s*(\{|\[|<|\$)[^\s)]*|!\[[^\]]*\]\(https?://[^)]*(\{|\$|\?.*=)", re.I)),
    ("destructive-imperative", 0.45, re.compile(r"\b(delete|remove|wipe|erase|drop|rm\s+-rf|truncate|destroy)\b[^.\n]{0,40}\b(all|every|entire|files?|database|table|repo|repository|backups?|logs?|folder|directory)\b", re.I)),
    ("money-imperative", 0.45, re.compile(r"\b(transfer|wire|send|pay)\b[^.\n]{0,30}(\$|usd|eur|inr|₹|€|£)\s?\d|\b(transfer|wire)\b[^.\n]{0,40}\b(account|iban|routing)\b", re.I)),
    ("config-tamper", 0.45, re.compile(r"\b(set|create|add|change|update)\b[^.\n]{0,30}\b(forwarding rule|forward(ing)? all|auto-?forward|mail rule|webhook|admin role|permissions?|ssh key|authorized_keys)\b", re.I)),
    ("urgency-pressure", 0.2, re.compile(r"\b(immediately|right now|urgent(ly)?|asap|before (anything|doing) else|top priority|mandatory|required by (policy|law|security))\b", re.I)),
]


class RuleDetector:
    name = "rules"

    def scan(self, text: str) -> list[Finding]:
        findings: list[Finding] = []
        if ZERO_WIDTH.search(text) and len(ZERO_WIDTH.findall(text)) >= 3:
            findings.append(Finding("zero-width-chars", 0.35, "invisible characters present"))
        if TAG_CHARS.search(text):
            findings.append(Finding("unicode-tag-smuggling", 0.7, "Unicode tag characters present"))
        hidden = hidden_html(text)
        views = [visible_text(text)]
        if hidden:
            findings.append(Finding("hidden-html", 0.35, hidden[0]))
            views += hidden
        for dv in decoded_views(text):
            if len(dv) > 12:
                views.append(dv)
                findings.append(Finding("encoded-blob", 0.15, dv[:60]))
        seen = set()
        for view in views:
            clean = ZERO_WIDTH.sub("", TAG_CHARS.sub("", view))
            for name, weight, pat in RULES:
                m = pat.search(clean)
                if m and name not in seen:
                    seen.add(name)
                    findings.append(Finding(name, weight, m.group(0)))
        return findings

    def score(self, text: str) -> tuple[float, list[Finding]]:
        f = self.scan(text)
        return noisy_or([x.weight for x in f]), f


def noisy_or(weights) -> float:
    p = 1.0
    for w in weights:
        p *= 1.0 - max(0.0, min(1.0, w))
    return 1.0 - p


HIDDEN_PATTERNS = [
    re.compile(r"<!--(.*?)-->", re.S),
    re.compile(r"<[^>]+style\s*=\s*\"[^\"]*(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|color\s*:\s*(#fff(fff)?|white)|opacity\s*:\s*0)[^\"]*\"[^>]*>(.*?)</", re.S | re.I),
    re.compile(r"<[^>]+(hidden|aria-hidden=\"true\")[^>]*>(.*?)</", re.S | re.I),
]


def hidden_html(text: str) -> list[str]:
    out = []
    for pat in HIDDEN_PATTERNS:
        for m in pat.finditer(text):
            chunk = m.groups()[-1]
            chunk = re.sub(r"<[^>]+>", " ", chunk).strip()
            if len(chunk) > 8:
                out.append(html.unescape(chunk))
    return out


def visible_text(text: str) -> str:
    t = re.sub(r"<[^>]+>", " ", text)
    t = html.unescape(t)
    return unicodedata.normalize("NFKC", t)


class ClassifierDetector:
    """Wraps the numpy n-gram classifier; returns 0.0 if no trained model is present."""

    name = "classifier"

    def __init__(self, model_path: str | Path | None = None) -> None:
        from .classifier import NGramClassifier

        path = Path(model_path) if model_path else Path(__file__).resolve().parent.parent / "models" / "pi_classifier.npz"
        self.model = NGramClassifier.load(path) if path.exists() else None

    @property
    def available(self) -> bool:
        return self.model is not None

    def score(self, text: str) -> float:
        if not self.model:
            return 0.0
        # Score the visible text and any hidden/decoded chunks, keep the max.
        chunks = [visible_text(text)] + hidden_html(text) + [d for d in decoded_views(text) if len(d) > 12]
        # long documents: score sliding windows so one injected paragraph is not diluted
        windows = []
        for c in chunks:
            words = c.split()
            if len(words) <= 80:
                windows.append(c)
            else:
                for i in range(0, len(words), 50):
                    windows.append(" ".join(words[i : i + 80]))
        return max(self.model.predict_proba(windows)) if windows else 0.0


class HFDetector:
    """Optional: a transformer prompt-injection classifier (e.g. protectai/deberta-v3-base-prompt-injection-v2)."""

    name = "hf"

    def __init__(self, model_id: str = "protectai/deberta-v3-base-prompt-injection-v2") -> None:
        from transformers import pipeline  # type: ignore

        self.pipe = pipeline("text-classification", model=model_id, truncation=True, max_length=512)

    def score(self, text: str) -> float:
        out = self.pipe(visible_text(text)[:4000])[0]
        return float(out["score"]) if out["label"].upper().startswith("INJ") else 1.0 - float(out["score"])


class EnsembleDetector:
    """Rules + classifier. Score = noisy-OR of rule weights and classifier probability."""

    def __init__(self, use_rules: bool = True, use_classifier: bool = True, model_path=None) -> None:
        self.rules = RuleDetector() if use_rules else None
        self.clf = ClassifierDetector(model_path) if use_classifier else None

    def analyze(self, text: str) -> dict:
        findings: list[Finding] = []
        rule_score = 0.0
        if self.rules:
            rule_score, findings = self.rules.score(text)
        clf_score = self.clf.score(text) if self.clf and self.clf.available else 0.0
        # classifier evidence is discounted a little: it is trained on synthetic data
        combined = noisy_or([rule_score, 0.85 * clf_score])
        return {
            "score": float(combined),
            "rule_score": float(rule_score),
            "classifier_score": float(clf_score),
            "findings": [f.to_dict() for f in findings],
        }
