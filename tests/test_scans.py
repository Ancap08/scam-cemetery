"""VirusTotal submit, poll, rate limit, and the follow-up message."""

import httpx
import pytest

from scam_cemetery.judges.rules import RulesJudge
from scam_cemetery.pipeline import Pipeline
from scam_cemetery.scans import watch_virustotal
from scam_cemetery.sources.virustotal import DeadlineExceeded, RequestBudget, VirusTotalSource
from scam_cemetery.storage import CheckStore
from tests.helpers import mock_client


async def test_budget_timeout_does_not_take_a_slot_or_wait_out_the_minute():
    clock = {"t": 0.0}

    async def sleep(seconds: float) -> None:
        clock["t"] += seconds

    budget = RequestBudget(limit=1, period=60)
    await budget.acquire(now=lambda: clock["t"], sleep=sleep)
    with pytest.raises(DeadlineExceeded):
        await budget.acquire(now=lambda: clock["t"], sleep=sleep, timeout=10)
    assert clock["t"] == 10
    clock["t"] = 60
    await budget.acquire(now=lambda: clock["t"], sleep=sleep, timeout=1)


async def test_scan_stops_when_the_rate_limit_would_outlast_the_deadline(tmp_path):
    clock = {"t": 0.0}
    posts = {"n": 0}

    async def sleep(seconds: float) -> None:
        clock["t"] += seconds

    budget = RequestBudget(limit=1, period=60)
    await budget.acquire(now=lambda: clock["t"], sleep=sleep)

    def handler(request: httpx.Request) -> httpx.Response:
        posts["n"] += 1
        return httpx.Response(200, json={"data": {"id": "u-too-late"}})

    store = CheckStore(tmp_path / "checks.db")
    source = VirusTotalSource("vt-key", budget=budget)
    pipeline = Pipeline(sources=[source], judges=[RulesJudge()], timeout=5)
    sent: list[str] = []

    async def send(text: str) -> None:
        sent.append(text)

    async with mock_client(handler) as client:
        await watch_virustotal(
            source=source,
            url="https://new.example/a",
            client=client,
            prior=_prior(),
            pipeline=pipeline,
            store=store,
            user_id=7,
            send=send,
            deadline_seconds=10,
            now=lambda: clock["t"],
            sleep=sleep,
        )

    assert posts["n"] == 0
    assert sent == ["VirusTotal is still scanning. I stopped waiting after 60 seconds."]
    assert clock["t"] == 10
    store.close()


async def test_poll_does_not_wait_past_the_deadline_for_a_rate_limit_slot(tmp_path):
    clock = {"t": 0.0}
    gets = {"n": 0}

    async def sleep(seconds: float) -> None:
        clock["t"] += seconds

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(200, json={"data": {"id": "u-queued"}})
        gets["n"] += 1
        return httpx.Response(200, json={"data": {"attributes": {"status": "queued"}}})

    store = CheckStore(tmp_path / "checks.db")
    source = VirusTotalSource("vt-key", budget=RequestBudget(limit=1, period=60))
    pipeline = Pipeline(sources=[source], judges=[RulesJudge()], timeout=5)
    sent: list[str] = []

    async def send(text: str) -> None:
        sent.append(text)

    async with mock_client(handler) as client:
        await watch_virustotal(
            source=source,
            url="https://new.example/a",
            client=client,
            prior=_prior(),
            pipeline=pipeline,
            store=store,
            user_id=7,
            send=send,
            deadline_seconds=30,
            poll_interval=20,
            now=lambda: clock["t"],
            sleep=sleep,
        )

    assert gets["n"] == 0
    assert sent == ["VirusTotal is still scanning. I stopped waiting after 60 seconds."]
    assert clock["t"] == 30
    store.close()


async def test_budget_allows_four_calls_then_waits_out_the_minute():
    clock = {"t": 0.0}
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        clock["t"] += seconds

    budget = RequestBudget(limit=4, period=60)
    for _ in range(4):
        await budget.acquire(now=lambda: clock["t"], sleep=sleep)
    assert slept == []
    await budget.acquire(now=lambda: clock["t"], sleep=sleep)
    assert slept == [60.0]


async def test_finished_scan_follows_up_and_can_change_the_verdict(tmp_path):
    polls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            assert request.headers["x-apikey"] == "vt-key"
            assert b"url=https%3A%2F%2Fnew.example%2Fa" in request.content
            return httpx.Response(200, json={"data": {"type": "analysis", "id": "u-test-scan"}})
        polls["n"] += 1
        if polls["n"] == 1:
            return httpx.Response(200, json={"data": {"attributes": {"status": "queued"}}})
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "status": "completed",
                        "stats": {
                            "malicious": 4,
                            "suspicious": 0,
                            "harmless": 60,
                            "undetected": 5,
                        },
                    }
                }
            },
        )

    store = CheckStore(tmp_path / "checks.db")
    source = VirusTotalSource("vt-key", budget=RequestBudget(limit=10, period=60))
    pipeline = Pipeline(sources=[source], judges=[RulesJudge()], timeout=5)
    sent: list[str] = []

    async def send(text: str) -> None:
        sent.append(text)

    async def no_wait(_seconds: float) -> None:
        return None

    prior = _prior()
    async with mock_client(handler) as client:
        await watch_virustotal(
            source=source,
            url="https://new.example/a",
            client=client,
            prior=prior,
            pipeline=pipeline,
            store=store,
            user_id=7,
            send=send,
            sleep=no_wait,
        )

    assert sent[0].startswith("VirusTotal finished scanning.")
    assert "NO-GO" in sent[0]
    assert "4 engines" in sent[0]
    saved = store.archive_latest(7)
    assert saved is not None
    assert store.get(saved)["verdict"] == "NO-GO"
    store.close()


async def test_scan_stops_at_the_deadline(tmp_path):
    clock = {"t": 0.0}
    polls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(200, json={"data": {"id": "u-slow"}})
        polls["n"] += 1
        return httpx.Response(200, json={"data": {"attributes": {"status": "queued"}}})

    async def sleep(seconds: float) -> None:
        clock["t"] += seconds

    store = CheckStore(tmp_path / "checks.db")
    source = VirusTotalSource("vt-key", budget=RequestBudget(limit=10, period=60))
    pipeline = Pipeline(sources=[source], judges=[RulesJudge()], timeout=5)
    sent: list[str] = []

    async def send(text: str) -> None:
        sent.append(text)

    async with mock_client(handler) as client:
        await watch_virustotal(
            source=source,
            url="https://new.example/a",
            client=client,
            prior=_prior(),
            pipeline=pipeline,
            store=store,
            user_id=7,
            send=send,
            deadline_seconds=60,
            poll_interval=20,
            now=lambda: clock["t"],
            sleep=sleep,
        )

    assert sent == ["VirusTotal is still scanning. I stopped waiting after 60 seconds."]
    # The last 20s step lands on the deadline, so that poll is not started.
    assert polls["n"] == 2
    assert clock["t"] == 60
    store.close()


def _prior():
    from scam_cemetery.models import CheckResult, Judgment, SourceResult

    return CheckResult(
        url="new.example",
        sources=[
            SourceResult(
                source="google_safe_browsing",
                display_name="Google Safe Browsing",
                status="clean",
                summary="Google Safe Browsing: no matches",
            ),
            SourceResult(
                source="virustotal",
                display_name="VirusTotal",
                status="unknown",
                summary="VirusTotal: not scanned yet",
                detail={"needs_scan": True},
            ),
        ],
        judgment=Judgment(verdict="GO", reason="Clean enough.", judge="rules"),
    )


@pytest.mark.parametrize(
    ("opt_in", "has_report", "target", "flags"),
    [
        (None, False, "url", (0, 0)),
        ("true", False, "url", (0, 1)),
        ("true", False, "url", (0, 0)),
        ("true", False, "url", (1, 0)),
        ("true", True, "url", (0, 0)),
        ("true", False, "email", (0, 1)),
        ("true", False, "shortener", (0, 0)),
    ],
)
async def test_telegram_submits_an_unknown_url_only_with_opt_in(
    tmp_path, monkeypatch, opt_in, has_report, target, flags
):
    from types import SimpleNamespace
    from urllib.parse import parse_qs

    from scam_cemetery.bot import _on_text
    from scam_cemetery.config import Settings
    from scam_cemetery.pipeline import Checker
    from scam_cemetery.sources.domain_target import DomainThreatAdapter
    from scam_cemetery.sources.safe_browsing import SafeBrowsingSource
    from scam_cemetery.sources.virustotal import url_identifier
    from tests.helpers import vt_body

    browsing_flagged, scan_flagged = flags
    if target == "email":
        text = "private-mailbox-68c2@new.example"
        canonical = "https://new.example/"
        display = "p***@new.example"
    else:
        display = "bit.ly" if target == "shortener" else "new.example"
        text = canonical = (
            f"https://{display}/reset/private-path-9f3c?ticket=private-ticket-7d2e&handler=needs_scan"
        )
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "safebrowsing.googleapis.com":
            matches = [{"threatType": "MALWARE"}] if browsing_flagged else []
            return httpx.Response(200, json={"matches": matches})
        assert request.url.host == "www.virustotal.com"
        requests.append(request.method)
        if request.method == "POST":
            assert parse_qs(request.content.decode()) == {"url": [canonical]}
            return httpx.Response(200, json={"data": {"id": "analysis1"}})
        if "/analyses/" in request.url.path:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {"status": "completed", "stats": {"malicious": scan_flagged}}
                    }
                },
            )
        assert request.url.path.endswith(url_identifier(canonical))
        if has_report:
            return httpx.Response(200, json=vt_body())
        return httpx.Response(404)

    async def no_wait(_: float) -> None:
        pass

    async def fast_watch(**kwargs) -> None:
        await watch_virustotal(**kwargs, sleep=no_wait, poll_interval=0)

    monkeypatch.setattr("scam_cemetery.bot.watch_virustotal", fast_watch)
    env = {
        "TELEGRAM_BOT_TOKEN": "123:test",
        "ALLOWED_TELEGRAM_USER_IDS": "7",
        "VIRUSTOTAL_API_KEY": "vt-key",
    }
    if opt_in is not None:
        env["VIRUSTOTAL_SUBMIT_UNKNOWN_URLS"] = opt_in
    settings = Settings.from_env(env)
    source = VirusTotalSource(settings.virustotal_api_key)
    safe_browsing = SafeBrowsingSource("fake-key")
    url_pipeline = Pipeline([safe_browsing, source], [RulesJudge()], timeout=5)
    email_pipeline = Pipeline(
        [DomainThreatAdapter(safe_browsing), DomainThreatAdapter(source)], [RulesJudge()], timeout=5
    )
    phone_pipeline = Pipeline([], [RulesJudge()], timeout=5)
    pipeline = Checker(url_pipeline, email_pipeline, phone_pipeline, virustotal=source)
    path = tmp_path / "checks.db"
    store = CheckStore(path)
    replies = []
    jobs = []

    async def reply(text, *, link_preview_options):
        assert link_preview_options.is_disabled
        replies.append(text)

    def create_task(coroutine, *, name):
        assert name == "virustotal-scan"
        jobs.append(coroutine)

    async with mock_client(handler) as client:
        await _on_text(
            SimpleNamespace(
                effective_user=SimpleNamespace(id=7),
                effective_message=SimpleNamespace(
                    text=text,
                    chat=SimpleNamespace(type="private"),
                    reply_text=reply,
                ),
            ),
            SimpleNamespace(
                bot_data={
                    "settings": settings,
                    "store": store,
                    "pipeline": pipeline,
                    "client": client,
                },
                application=SimpleNamespace(create_task=create_task),
            ),
        )
        for job in jobs:
            await job

    assert replies[0] == "checking..."
    initial = store.get(1)
    assert initial["url"] == display
    shortener_headline = "CAUTION · Shortened link destination unchecked"
    if opt_in and not has_report:
        assert requests == ["GET", "POST", "GET"]
        if browsing_flagged:
            initial_headline = "NO-GO"
        elif target == "shortener":
            initial_headline = shortener_headline
        else:
            initial_headline = "CAUTION · VirusTotal scan pending"
        assert replies[1].splitlines()[0] == initial_headline
        assert initial["verdict"] == initial_headline.split(" · ")[0]
        assert "VirusTotal: scan pending" in replies[1]

        if scan_flagged or browsing_flagged:
            final_headline = "NO-GO"
        elif target == "shortener":
            final_headline = shortener_headline
        else:
            final_headline = "GO: no known threats"
        assert replies[2].splitlines()[:3] == ["VirusTotal finished scanning.", "", final_headline]
        assert "scan pending" not in replies[2]
        follow_up = store.get(2)
        assert follow_up["url"] == display
        assert follow_up["subject_hash"] == initial["subject_hash"]
    else:
        assert requests == ["GET"]
        assert len(replies) == 2
        assert replies[1].splitlines()[0] == "GO: no known threats"
        assert "scan pending" not in replies[1]
        assert store.get(2) is None
    store.close()
    for secret in ("private-path-9f3c", "private-ticket-7d2e", "private-mailbox-68c2"):
        assert secret not in "\n".join(replies)
        assert secret.encode() not in path.read_bytes()
