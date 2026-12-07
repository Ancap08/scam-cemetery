"""v1.1: links get the lookalike and domain-age checks, and replies cannot be tapped."""

from datetime import UTC, datetime

import httpx
import pytest

from scam_cemetery.config import Settings
from scam_cemetery.formatting import defang, format_report
from scam_cemetery.judges.rules import RulesJudge
from scam_cemetery.main import build_pipeline
from scam_cemetery.models import CheckResult, Judgment
from scam_cemetery.pipeline import Pipeline
from scam_cemetery.sources.link_domain import LinkDomainAgeSource, LinkLookalikeSource, link_host
from scam_cemetery.sources.lookalike import assess_domain
from tests.helpers import mock_client, source

_NOW = datetime(2026, 12, 2, tzinfo=UTC)


def _rdap(registered: dict[str, str]):
    """RDAP mock. ``registered`` maps a domain to its registration date."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "data.iana.org":
            return httpx.Response(
                200,
                json={"services": [[["com", "top", "vip"], ["https://rdap.test/rdap/"]]]},
            )
        name = request.url.path.rsplit("/", 1)[-1]
        seen.append(name)
        if name in registered:
            return httpx.Response(
                200,
                json={"events": [{"eventAction": "registration", "eventDate": registered[name]}]},
            )
        return httpx.Response(404, json={})

    return handler, seen


# --- lookalike gaps found in the v1 review ---------------------------------


@pytest.mark.parametrize(
    ("host", "how"),
    [
        ("paypa1-login.com", "added words"),  # digit swap plus a bait word
        ("usps.com-trackhelp.vip", "embedded domain"),  # brand.com- glued to the next word
        ("xn--pypal-4ve.com", "homoglyph"),  # punycode of a Cyrillic a
        ("arnazon.com", "homoglyph"),  # rn reads as m
        ("usps-redelivery-fee.top", "added words"),
        ("netflix-billing.com", "added words"),
        ("irs-refund.org", "added words"),
        ("coinbase-support.com", "added words"),
    ],
)
def test_lookalikes_missed_in_v1_are_now_caught(host: str, how: str):
    result = assess_domain(host)
    assert result.status == "malicious", result.summary
    assert result.detail["how"] == how


@pytest.mark.parametrize(
    "host",
    ["paypal.co.uk", "amazon.de", "google.ca", "paypal.me", "irs.gov", "www.netflix.com"],
)
def test_a_brand_on_a_country_domain_or_its_own_domain_is_not_flagged(host: str):
    assert assess_domain(host).status == "clean"


def test_a_brand_name_on_another_generic_tld_is_caution_not_no_go():
    result = assess_domain("paypal.org")
    assert result.status == "suspicious"
    assert result.detail["how"] == "different top-level domain"


@pytest.mark.parametrize("host", ["modern.com", "apple-pie.com", "netflixandchill.com", "chase.co"])
def test_ordinary_names_stay_clean(host: str):
    # chase.co is a country domain with the brand name, so it is treated like the brand.
    assert assess_domain(host).status == "clean"


# --- the link pipeline -------------------------------------------------------


def test_link_host_reads_the_registrable_part_and_skips_ip_addresses():
    assert link_host("https://Login.PayPal.com:8443/x?y=1") == "login.paypal.com"
    assert link_host("http://1.2.3.4/admin") is None
    assert link_host("not a url") is None


@pytest.mark.parametrize(
    ("host", "expected_headline"),
    [
        ("bit.ly", "CAUTION · Shortened link destination unchecked"),
        ("www.tinyurl.com", "CAUTION · Shortened link destination unchecked"),
        ("bit.ly.example", "GO: no known threats"),
    ],
)
async def test_an_unresolved_shortener_cannot_get_go(host, expected_headline):
    from scam_cemetery.sources.safe_browsing import SafeBrowsingSource

    pipeline = Pipeline([SafeBrowsingSource("fake-key")], [RulesJudge()], timeout=5)
    async with mock_client(lambda request: httpx.Response(200, json={})) as client:
        result = await pipeline.check(f"https://{host}/sample", client)
    assert format_report(result).splitlines()[0] == expected_headline


async def test_link_lookalike_flags_a_phish_that_no_blocklist_knows():
    pipeline = Pipeline(
        sources=[LinkLookalikeSource()],
        judges=[RulesJudge()],
        timeout=5,
    )
    async with mock_client(lambda request: httpx.Response(500)) as client:
        result = await pipeline.check("https://paypa1-login.com/verify", client)
    assert result.judgment.verdict == "NO-GO"


async def test_link_domain_age_marks_a_new_domain_suspicious_and_asks_for_the_parent():
    handler, seen = _rdap({"redelivery-now.top": "2026-11-28T00:00:00Z"})
    async with mock_client(handler) as client:
        result = await LinkDomainAgeSource(now=lambda: _NOW).lookup(
            "https://track.redelivery-now.top/pay", client
        )
    assert seen == ["track.redelivery-now.top", "redelivery-now.top"]
    assert result.status == "suspicious"
    assert result.detail["age_days"] == 4


async def test_link_domain_age_converts_a_unicode_host_for_rdap():
    handler, seen = _rdap({})
    async with mock_client(handler) as client:
        result = await LinkDomainAgeSource(now=lambda: _NOW).lookup(
            "https://pаypal.com/login", client
        )
    assert seen == ["xn--pypal-4ve.com"]
    assert result.status == "unknown"


async def test_link_domain_age_skips_an_ip_address_without_a_request():
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no request expected")

    async with mock_client(handler) as client:
        result = await LinkDomainAgeSource().lookup("http://1.2.3.4/", client)
    assert result.status == "unknown"


async def test_build_pipeline_runs_lookalike_and_age_on_links(monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test")
    monkeypatch.setenv("ALLOWED_TELEGRAM_USER_IDS", "1")
    for key in (
        "XAI_API_KEY",
        "GOOGLE_SAFE_BROWSING_KEY",
        "VIRUSTOTAL_API_KEY",
        "URLHAUS_AUTH_KEY",
        "NUMVERIFY_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    handler, _ = _rdap({"usps.com-trackhelp.vip": "2026-11-30T00:00:00Z"})
    async with mock_client(handler) as client:
        checker = build_pipeline(Settings.from_env(), client)
        result = await checker.check("https://usps.com-trackhelp.vip/pay", client)
    names = [item.source for item in result.sources]
    assert "brand_lookalike" in names
    assert "domain_age" in names
    assert result.judgment.verdict == "NO-GO"


# --- replies -------------------------------------------------------------------


def test_defang_breaks_links_and_bare_domains_but_not_ordinary_text():
    assert defang("https://evil.example/a.b") == "hxxps://evil[.]example/a.b"
    assert defang("Brand lookalike: paypa1.com resembles PayPal (paypal.com)") == (
        "Brand lookalike: paypa1[.]com resembles PayPal (paypal[.]com)"
    )
    assert defang("b***@paypa1.com") == "b***@paypa1[.]com"
    assert (
        defang("U.S. Bank costs $1.99, e.g. this URL.") == "U.S. Bank costs $1.99, e.g. this URL."
    )


def test_report_defangs_the_subject_and_sources():
    result = CheckResult(
        url="https://usps.com-trackhelp.vip/pay",
        sources=[
            source(
                "brand_lookalike",
                "malicious",
                summary="Brand lookalike: usps.com-trackhelp.vip resembles USPS (usps.com)",
            )
        ],
        judgment=Judgment(
            verdict="NO-GO", reason="Brand lookalike flagged this URL.", judge="rules"
        ),
    )
    text = format_report(result)
    assert "https://" not in text
    assert "usps.com" not in text
    assert text.splitlines()[1] == "usps[.]com-trackhelp[.]vip"
    assert "/pay" not in text


def test_go_says_no_known_threats_and_how_to_stay_safe():
    result = CheckResult(
        url="https://example.com/",
        sources=[source("sb", "clean", summary="Google Safe Browsing: no matches")],
        judgment=Judgment(verdict="GO", reason="A source came back clean.", judge="rules"),
    )
    text = format_report(result)
    assert text.splitlines()[0] == "GO: no known threats"
    assert "go to the site yourself" in text
    no_go = format_report(
        CheckResult(
            url="https://example.com/",
            sources=[],
            judgment=Judgment(verdict="NO-GO", reason="x", judge="rules"),
        )
    )
    assert no_go.splitlines()[0] == "NO-GO"


async def test_link_checks_cannot_make_a_link_go_on_their_own():
    """With every blocklist down, an old, non-lookalike link is still CAUTION, as in v1."""
    handler, _ = _rdap({"example.com": "1995-08-14T00:00:00Z"})
    pipeline = Pipeline(
        sources=[LinkLookalikeSource(), LinkDomainAgeSource(now=lambda: _NOW)],
        judges=[RulesJudge()],
        timeout=5,
    )
    async with mock_client(handler) as client:
        result = await pipeline.check("https://example.com/", client)
    assert [item.status for item in result.sources] == ["unknown", "unknown"]
    assert result.judgment.verdict == "CAUTION"


async def test_domain_age_walks_to_the_parent_when_the_registry_says_400():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "data.iana.org":
            return httpx.Response(200, json={"services": [[["org"], ["https://rdap.test/"]]]})
        name = request.url.path.rsplit("/", 1)[-1]
        seen.append(name)
        if name == "wikipedia.org":
            return httpx.Response(
                200,
                json={
                    "events": [{"eventAction": "registration", "eventDate": "2001-01-13T00:00:00Z"}]
                },
            )
        return httpx.Response(400, json={})

    async with mock_client(handler) as client:
        result = await LinkDomainAgeSource(now=lambda: _NOW).lookup(
            "https://www.wikipedia.org/", client
        )
    assert seen == ["www.wikipedia.org", "wikipedia.org"]
    assert result.detail["registered_domain"] == "wikipedia.org"
