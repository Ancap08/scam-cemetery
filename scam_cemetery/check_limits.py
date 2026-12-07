"""Keep incomplete checks from producing a GO verdict."""

from dataclasses import replace

from scam_cemetery.models import CheckResult, Judgment
from scam_cemetery.url_extract import url_hostname

# Keep this list to services that regularly obscure a destination. Match by
# domain boundary so names such as bit.ly.example.org stay ordinary hosts.
_SHORTENERS = (
    "bit.ly",
    "buff.ly",
    "cutt.ly",
    "is.gd",
    "ow.ly",
    "rb.gy",
    "rebrand.ly",
    "shorturl.at",
    "t.co",
    "tinyurl.com",
)


def apply_check_limits(result: CheckResult, *, scan_pending: bool = False) -> CheckResult:
    if scan_pending:
        sources = [
            replace(item, summary="VirusTotal: scan pending")
            if item.source == "virustotal"
            else item
            for item in result.sources
        ]
        result = replace(result, sources=sources)

    if result.judgment.verdict != "GO":
        return result
    if result.subject_type == "url" and _is_shortener(result.url):
        qualifier = "Shortened link destination unchecked"
        reason = "The checks covered the shortened URL. The destination is still unknown."
    elif scan_pending:
        qualifier = "VirusTotal scan pending"
        reason = "Wait for the VirusTotal follow-up before relying on this check."
    else:
        return result

    return replace(
        result,
        judgment=Judgment(verdict="CAUTION", reason=reason, judge="rules", qualifier=qualifier),
    )


def _is_shortener(url: str) -> bool:
    host = url_hostname(url).rstrip(".")
    return any(host == domain or host.endswith(f".{domain}") for domain in _SHORTENERS)
