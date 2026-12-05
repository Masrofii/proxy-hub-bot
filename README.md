# Proxy Hub Bot

Telegram bot + proxy scraper / verifier in a single Python file. It fetches
proxies from 70+ public sources, TCP-prechecks them, verifies them through real
requests, geolocates the exits, and posts the live results to Telegram. Each
protocol message lists the **5 fastest** proxies; the attached `.txt` has the
full sorted list.

## Bot commands

| Command | Description |
| --- | --- |
| `/start` / `/help` | Show help |
| `/scrape` | Scrape and send results now |
| `/status` | Show settings and last run |
| `/setinterval 30` | Auto-scrape every N minutes (min 10) |
| `/stop` | Disable the auto schedule |
| `/types http,socks4,socks5` | Protocols to scrape |
| `/country all` or `/country US,TR,DE` | Country filter |
| `/elite on\|off` | Elite (non-leaking) proxies only |
| `/workers auto\|60` · `/limit 3000` | Concurrency (auto tunes to the instance) / candidate cap |
| `/check` | Send a `.txt` file with caption `/check` to re-test a list |

## Render deployment

The service runs as a Docker web service. The app starts a tiny health server on
`$PORT` and uses `RENDER_EXTERNAL_URL` to ping itself every 10 minutes so a free
instance does not spin down.

Environment variables:

| Key | Value |
| --- | --- |
| `BOT_TOKEN` | Telegram bot token from @BotFather |
| `ADMIN_IDS` | Comma-separated Telegram user IDs allowed to use the bot in private |
| `DATA_DIR` | `/data` (ephemeral on Render) |
| `DEFAULT_WORKERS` | `auto` (tunes to container CPU/RAM) |
| `DEFAULT_MAX_CHECK` | `3000` |
| `MAX_WORKERS` | Hard ceiling for `/workers` (default `400`) |
| `FAST_MODE` | `1` skips the second HTTPS check (about 2× faster) |
| `TOP_SHOW` | Fastest proxies listed in the chat message (default `5`) |
| `AUTO_CHAT_ID` · `AUTO_INTERVAL_MIN` | Optional: re-create an auto schedule on every boot (survives free-tier restarts) |
| `START_DELAY` | Seconds to wait before polling so rolling deploys don't collide |

## Local run

```bash
pip install -r requirements.txt
export BOT_TOKEN="123:abc"
export ADMIN_IDS="123456789"
python proxy_hub.py --bot
```
