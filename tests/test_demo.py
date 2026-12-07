"""The demo exercises the same rules and reports without starting the bot."""

from scam_cemetery.main import main


def test_demo_prints_three_verdicts_without_credentials_or_requests(monkeypatch, capsys):
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("ALLOWED_TELEGRAM_USER_IDS", raising=False)

    def unexpected(*args, **kwargs):
        raise AssertionError("Demo should not initialize production services")

    monkeypatch.setattr("scam_cemetery.main.httpx.AsyncClient", unexpected)
    monkeypatch.setattr("scam_cemetery.main.Settings.from_env", unexpected)
    monkeypatch.setattr("scam_cemetery.main.CheckStore", unexpected)
    main(["--demo"])

    output = capsys.readouterr().out
    assert "Offline demo · simulated reputation results" in output
    assert "GO: no known threats\nexample[.]com" in output
    assert "CAUTION · Shortened link destination unchecked\nbit[.]ly" in output
    assert "NO-GO\npaypa1-login[.]example" in output
    assert "resembles PayPal" in output
