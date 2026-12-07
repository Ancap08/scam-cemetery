# Scam Cemetery

[![CI](https://github.com/Ancap08/scam-cemetery/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Ancap08/scam-cemetery/actions/workflows/ci.yml)

Scam Cemetery is a self-hosted Telegram bot for checking suspicious links, email addresses, and phone numbers. It returns a **GO**, **CAUTION**, or **NO-GO** verdict and shows which checks contributed to it.

![Telegram reply showing a NO-GO verdict, a defanged URL, and the brand lookalike finding that triggered it.](docs/telegram-no-go-v1.1.png)

In this v1.1 screenshot, a PayPal lookalike triggered **NO-GO** even though the reputation services returned no flags. Current replies show the defanged hostname (`[.]`) and disable link previews.

## Try the offline demo

From the repository root with Python 3.12:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m scam_cemetery --demo
```

The demo prints **GO**, **CAUTION**, and **NO-GO** examples using simulated reputation results and the bot's rules and formatter. It runs offline and needs no Telegram configuration or API keys.

## What it checks

| Input | Checks |
| --- | --- |
| Link | Google Safe Browsing, VirusTotal, URLhaus, brand lookalikes, and domain registration age via RDAP |
| Email address | Address syntax, MX/SPF/DMARC records, domain age, disposable domains, brand lookalikes, and reputation checks on the domain |
| Phone number | Offline validity, region, and line type using libphonenumber, with an optional Numverify lookup |

Sources run in parallel with individual timeouts. The [rules](scam_cemetery/judges/rules.py) determine the verdict. Optional Grok-generated explanations are used only when the model agrees with the rules. With `VIRUSTOTAL_SUBMIT_UNKNOWN_URLS=true`, the bot can submit a URL for analysis when VirusTotal has no report and send a follow-up.

- **NO-GO** when any source flags the item as malicious.
- **CAUTION** when a source finds a suspicious signal or no source returns a clean result.
- **GO** when at least one source returns a clean result and none report a malicious or suspicious signal, subject to the limits below.

A queued VirusTotal scan or an unresolved destination on a known shortener caps the verdict at **CAUTION**. An otherwise clean result names the incomplete check in its headline. A completed VirusTotal scan can change the verdict. The bot leaves redirects unresolved. See the [design notes and known limits](DECISIONS.md) for details.

## Run the Telegram bot

1. Create a bot with [@BotFather](https://t.me/BotFather) using `/newbot`.
2. Run `cp .env.example .env` and open `.env`. Set `TELEGRAM_BOT_TOKEN` and `ALLOWED_TELEGRAM_USER_IDS` (comma-separated numeric Telegram user IDs). The bot responds only to allowlisted users in private chats.
3. Add the optional keys for the services you want to use. Blank keys skip the corresponding service. See [.env.example](.env.example) for optional settings and the Telegram ID setup hint.

| Variable | Service |
| --- | --- |
| `GOOGLE_SAFE_BROWSING_KEY` | Enable the Safe Browsing API in Google Cloud and create an API key |
| `VIRUSTOTAL_API_KEY` | VirusTotal report lookups |
| `VIRUSTOTAL_SUBMIT_UNKNOWN_URLS` | Submit unknown URLs to VirusTotal for analysis. Defaults to `false` and requires the API key. |
| `URLHAUS_AUTH_KEY` | [abuse.ch authentication portal](https://auth.abuse.ch/) |
| `XAI_API_KEY` | xAI, for optional Grok-generated explanations |
| `NUMVERIFY_API_KEY` | [Numverify](https://numverify.com/) for live carrier and line-type data |

Start with Docker Compose:

```bash
docker compose up -d --build
docker compose logs -f bot
```

The container uses Telegram long polling and exposes no inbound ports. It keeps SQLite data in the `bot-data` volume. `docker compose down` stops the bot and keeps the volume.

To run without Docker, use the Python environment from the demo instructions, then load the configuration and start the bot:

```bash
set -a
source .env
set +a
python -m scam_cemetery
```

## Data handling

- Configured reputation services receive the normalized URL, including its path and query string. Email reputation lookups use the domain. Keep password-reset links, signed URLs, and other links with private tokens out of those lookups.
- For URLs, replies and logs show the hostname. New SQLite records keep the hostname and a SHA-256 fingerprint of the normalized URL. Email and phone records keep a redacted display value and a fingerprint. Older database records and logs may still contain full URLs.
- If enabled, xAI receives the hostname or redacted subject and the check results. Numverify receives the phone number when its key is configured.
- SQLite records expire after 90 days unless archived. In Telegram, `/archive` keeps the latest check and `/start` shows usage.

## Development

Install with `python -m pip install -e ".[dev]"` and run `python -m pytest`. Tests use fixtures and mocked service requests. CI also runs `ruff check .` and `ruff format --check .`.

## License

[MIT](LICENSE). The bundled disposable-domain list keeps its [own MIT notice](scam_cemetery/data/DISPOSABLE_DOMAINS_LICENSE).
