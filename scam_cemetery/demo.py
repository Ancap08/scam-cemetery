"""Show example verdicts using local data and the production report formatter."""

from scam_cemetery.check_limits import apply_check_limits
from scam_cemetery.formatting import format_report
from scam_cemetery.judges.rules import RulesJudge
from scam_cemetery.models import CheckResult
from scam_cemetery.sources.lookalike import assess_domain
from scam_cemetery.sources.safe_browsing import parse_safe_browsing


async def run_demo() -> None:
    judge = RulesJudge()
    clean = parse_safe_browsing({})
    lookalike_host = "paypa1-login.example"
    examples = (
        ("example.com", [clean]),
        ("bit.ly", [clean]),
        (lookalike_host, [clean, assess_domain(lookalike_host)]),
    )

    print("Offline demo · simulated reputation results")
    for host, sources in examples:
        judgment = await judge.judge(host, sources)
        result = apply_check_limits(CheckResult(url=host, sources=sources, judgment=judgment))
        print()
        print(format_report(result))
