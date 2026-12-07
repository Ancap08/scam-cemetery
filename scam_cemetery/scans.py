"""Background VirusTotal scan. The first reply does not wait for this."""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import replace

import httpx

from scam_cemetery.check_limits import apply_check_limits
from scam_cemetery.formatting import defang, format_report, split_for_telegram
from scam_cemetery.models import CheckResult
from scam_cemetery.pipeline import Checker, Pipeline, scrub_source
from scam_cemetery.sources.base import SourceFailure
from scam_cemetery.sources.virustotal import DeadlineExceeded, VirusTotalSource
from scam_cemetery.storage import CheckStore
from scam_cemetery.subjects import scrub_text

logger = logging.getLogger(__name__)

SCAN_DEADLINE_SECONDS = 60.0
POLL_INTERVAL_SECONDS = 20.0
SCAN_TIMEOUT_MESSAGE = "VirusTotal is still scanning. I stopped waiting after 60 seconds."
Send = Callable[[str], Awaitable[None]]


async def watch_virustotal(
    *,
    source: VirusTotalSource,
    url: str,
    client: httpx.AsyncClient,
    prior: CheckResult,
    pipeline: Pipeline | Checker,
    store: CheckStore,
    user_id: int,
    send: Send,
    deadline_seconds: float = SCAN_DEADLINE_SECONDS,
    poll_interval: float = POLL_INTERVAL_SECONDS,
    now: Callable[[], float] | None = None,
    sleep: Callable[[float], Awaitable[None]] | None = None,
) -> None:
    """Submit ``url``, poll until the scan finishes or ``deadline_seconds`` elapses, then reply."""
    clock = now or time.monotonic
    pause = sleep or asyncio.sleep
    started = clock()

    def remaining() -> float:
        return deadline_seconds - (clock() - started)

    try:
        if remaining() <= 0:
            raise DeadlineExceeded()
        analysis_id = await source.submit(url, client, timeout=remaining(), now=clock, sleep=pause)
    except DeadlineExceeded:
        await send(SCAN_TIMEOUT_MESSAGE)
        return
    except SourceFailure as exc:
        reason = defang(scrub_text(exc.reason, url, prior.url))
        await send(f"VirusTotal scan was not submitted ({reason}).")
        return
    except Exception as exc:
        logger.warning("virustotal submit failed (%s)", type(exc).__name__)
        await send("VirusTotal scan was not submitted.")
        return

    while True:
        left = remaining()
        if left <= 0:
            await send(SCAN_TIMEOUT_MESSAGE)
            return
        await pause(min(poll_interval, left))
        left = remaining()
        if left <= 0:
            await send(SCAN_TIMEOUT_MESSAGE)
            return
        try:
            polled = await source.poll(analysis_id, client, timeout=left, now=clock, sleep=pause)
        except DeadlineExceeded:
            await send(SCAN_TIMEOUT_MESSAGE)
            return
        except SourceFailure as exc:
            reason = defang(scrub_text(exc.reason, url, prior.url))
            await send(f"VirusTotal scan check failed ({reason}).")
            return
        except Exception as exc:
            logger.warning("virustotal poll failed (%s)", type(exc).__name__)
            await send("VirusTotal scan check failed.")
            return
        if polled is None:
            continue
        polled = scrub_source(polled, url, prior.url)
        sources = [polled if item.source == polled.source else item for item in prior.sources]
        judgment = await pipeline.judge(prior.url, sources, subject_type=prior.subject_type)
        judgment = replace(judgment, reason=scrub_text(judgment.reason, url, prior.url))
        result = apply_check_limits(replace(prior, sources=sources, judgment=judgment))
        store.save(result, telegram_user_id=user_id)
        text = "VirusTotal finished scanning.\n\n" + format_report(result)
        for chunk in split_for_telegram(text):
            await send(chunk)
        return
