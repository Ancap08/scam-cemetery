# Scam Cemetery

[![CI](https://github.com/Ancap08/scam-cemetery/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Ancap08/scam-cemetery/actions/workflows/ci.yml)

Scam Cemetery is a self-hosted Telegram bot for checking suspicious links, email addresses, and phone numbers. It returns a **GO**, **CAUTION**, or **NO-GO** verdict and shows which checks contributed to it.

![Telegram reply showing a NO-GO verdict, a defanged URL, and the brand lookalike finding that triggered it.](docs/telegram-no-go-v1.1.png)

In this check, the reputation services returned no flags. A PayPal lookalike triggered the **NO-GO** verdict. The reply displays a defanged URL (`hxxps` and `[.]`) and disables link previews.

## What it checks

| Input | Checks |
| --- | --- |
| Link | Google Safe Browsing, VirusTotal, URLhaus, brand lookalikes, and domain registration age via RDAP |
| Email address | Address syntax, MX/SPF/DMARC records, domain age, disposable domains, brand lookalikes, and reputation checks on the domain |
| Phone number | Offline validity, region, and line type using libphonenumber, with an optional Numverify lookup |

Sources run in parallel with individual timeouts. The [rules](scam_cemetery/judges/rules.py) determine the verdict. Optional Grok-generated explanations are used only when the model agrees with the rules. If VirusTotal has no report for a URL, the bot can submit it for analysis and send a follow-up.

- **NO-GO** when any source flags the item as malicious.
- **CAUTION** when a source finds a suspicious signal or no source returns a clean result.
- **GO** when at least one source returns a clean result and none report a malicious or suspicious signal. This is based on the results available so far, including when a VirusTotal scan is still pending.

The bot checks the submitted URL. For a shortened link, the host checks see the shortener and the bot leaves redirects unresolved. See the [design notes and known limits](DECISIONS.md) for details.

## Try the tests without API keys

The tests exercise the lookalike verdict and the VirusTotal follow-up with local fixtures and mocked requests. From the repository root with Python 3.12:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest -q tests/test_link_checks.py tests/test_scans.py
```

Run the full suite with `python -m pytest`. CI also runs `ruff check .` and `ruff format --check .`.

## Run the Telegram bot

1. Create a bot with [@BotFather](https://t.me/BotFather) using `/newbot`.
2. Run `cp .env.example .env` and open `.env`. Set `TELEGRAM_BOT_TOKEN` and `ALLOWED_TELEGRAM_USER_IDS` (comma-separated numeric Telegram user IDs). The bot responds only to allowlisted users in private chats.
3. Add the optional keys for the services you want to use. Blank keys skip the corresponding service. See [.env.example](.env.example) for optional settings and the Telegram ID setup hint.

| Variable | Service |
| --- | --- |
| `GOOGLE_SAFE_BROWSING_KEY` | Enable the Safe Browsing API in Google Cloud and create an API key |
| `VIRUSTOTAL_API_KEY` | VirusTotal |
| `URLHAUS_AUTH_KEY` | [abuse.ch authentication portal](https://auth.abuse.ch/) |
| `XAI_API_KEY` | xAI, for optional Grok-generated explanations |
| `NUMVERIFY_API_KEY` | [Numverify](https://numverify.com/) for live carrier and line-type data |

Start with Docker Compose:

```bash
docker compose up -d --build
docker compose logs -f bot
```

The container uses Telegram long polling and exposes no inbound ports. It keeps SQLite data in the `bot-data` volume. `docker compose down` stops the bot and keeps the volume.

To run without Docker, use the Python environment from the test instructions, then load the configuration and start the bot:

```bash
set -a
source .env
set +a
python -m scam_cemetery
```

## Data handling

- Configured reputation services receive submitted URLs or the domain of an email address. VirusTotal may receive a new submission for analysis. If enabled, xAI receives the URL or redacted subject and the check results. Numverify receives the phone number only when its key is configured.
- The bot stores normalized URLs, including query strings, and logs them. Email and phone records in SQLite use a redacted display value and a SHA-256 hash of the normalized input. Keep password-reset links, signed URLs, and other links with private tokens out of the bot.
- SQLite records expire after 90 days unless archived. In Telegram, `/archive` keeps the latest check and `/start` shows usage.

## License

[MIT](LICENSE). The bundled disposable-domain list keeps its [own MIT notice](scam_cemetery/data/DISPOSABLE_DOMAINS_LICENSE).
