"""Turn a finished check into the Telegram follow-up.

Everything that looks like a link or a domain is defanged (``hxxps://evil[.]com``)
so a NO-GO reply never hands the reader a link they can tap.
"""

import re

from scam_cemetery.models import CheckResult
from scam_cemetery.url_extract import url_hostname

# Telegram rejects a text message longer than this.
TELEGRAM_TEXT_LIMIT = 4096

_HEADLINES = {
    "GO": "GO: no known threats",
}

GO_ADVICE = (
    "No list has flagged it, but brand-new scams can be missing. If it asks you to log in "
    "or pay, go to the site yourself instead of using the link."
)

_SCHEME = re.compile(r"(?i)\bhttp(s?)://")
# A dotted name whose last label is at least two letters: paypal.com, evil.example,
# pаypal.com. "U.S.", "e.g." and "$1.99" do not match.
_HOST = re.compile(r"(?<![\w.-])(?:[\w-]+\.)+[^\W\d_]{2,63}(?![\w-])")

_JUDGE_LABELS = {
    "grok": "Grok",
    "rules": "Rules",
}


def format_report(result: CheckResult) -> str:
    """Verdict, the URL, one line per source, then the judge's sentence."""
    label = _JUDGE_LABELS.get(result.judgment.judge, result.judgment.judge)
    source_lines = [item.summary.replace("\n", " ") for item in result.sources]
    reason = result.judgment.reason.replace("\n", " ")
    body = "\n".join(source_lines)
    verdict = result.judgment.verdict
    headline = _HEADLINES.get(verdict, verdict)
    if result.judgment.qualifier:
        headline = f"{headline} · {result.judgment.qualifier}"
    subject = result.url
    if result.subject_type == "url":
        subject = url_hostname(subject).replace(".", "[.]")
    text = f"{headline}\n{subject}\n\n{body}\n\n{label}: {reason}"
    if verdict == "GO":
        text += f"\n\n{GO_ADVICE}"
    return defang(text)


def defang(text: str) -> str:
    """Make links and domains in ``text`` impossible to tap in Telegram."""
    text = _SCHEME.sub(lambda match: f"hxxp{match.group(1)}://", text)
    return _HOST.sub(lambda match: match.group(0).replace(".", "[.]"), text)


def split_for_telegram(text: str, limit: int = TELEGRAM_TEXT_LIMIT) -> list[str]:
    """Break a reply into pieces Telegram will accept.

    Prefer a blank line, then any newline, then a hard cut. Nothing is dropped.
    """
    if limit < 1:
        raise ValueError("limit must be positive")
    if len(text) <= limit:
        return [text] if text else []

    chunks: list[str] = []
    remaining = text
    while remaining:
        if len(remaining) <= limit:
            chunks.append(remaining)
            break
        window = remaining[:limit]
        cut = window.rfind("\n\n")
        if cut < 1:
            cut = window.rfind("\n")
        if cut < 1:
            cut = limit
        chunk = remaining[:cut].rstrip("\n")
        remaining = remaining[cut:].lstrip("\n")
        if chunk:
            chunks.append(chunk)
    return chunks
