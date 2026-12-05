# Proxy Hub Bot

Telegram bot + proxy scraper / verifier in a single Python file. It fetches
proxies from 220+ public sources for HTTP, SOCKS4, and SOCKS5, TCP-prechecks
them, verifies them through real requests, geolocates the exits, and posts the
live results to Telegram. Sources include plain lists, JSON APIs, and
scheme-qualified multi-protocol feeds; each feed is fetched once and every
proxy is routed to the protocol it actually supports. Every source gets an
equal share of the candidate pool, so one huge stale list cannot crowd out the
fresher ones. Each protocol message lists the **5 fastest** proxies; the
attached `.txt` has the full sorted list.

## Bot commands

| Command | Description |
| --- | --- |
| `/start` / `/help` | Show help |
| `/scrape [300]` | Scrape and send results now; optional candidate cap per protocol |
| `/status` | Show settings and last run |
| `/host` | Server specs (CPU / RAM / disk) + live usage of them |
| `/setinterval 30` | Auto-scrape every N minutes (min 10) |
| `/stop` | Disable the auto schedule |
| `/types http,socks4,socks5` | Protocols to scrape |
| `/country all` or `/country US,TR,DE` | Country filter |
| `/elite on\|off` | Elite (non-leaking) proxies only |
| `/workers auto\|60` · `/limit 3000` | Concurrency (auto tunes to the instance) / candidate cap per protocol |
| `/check` | Send a `.txt` file with caption `/check` to re-test a list |

## Altare deployment (current)

The bot runs on an Altare **Generic — Python** app in Amsterdam
(4 GB RAM / 125% CPU / 3 GB disk). `app.py` is a small launcher that makes the
template's `.local` packages importable, writes `bot.log` + `heartbeat.txt`, and
then runs `proxy_hub.py --bot`.

Upload `proxy_hub.py`, `requirements.txt`, and `app.py` through **Files**, set the
startup command to export `BOT_TOKEN`, `ADMIN_IDS`, `MAX_WORKERS=480`,
`FAST_MODE=1`, and `TOP_SHOW=5`, then start the server. All three protocols are
fetched and verified together in one shared worker pool, so the thread budget is
used for the whole run instead of one protocol at a time. `/host` reports the
container's limits and live CPU / RAM / disk usage.

## Render deployment (legacy)

The service runs as a Docker web service. The app starts a tiny health server on
`$PORT` and uses `RENDER_EXTERNAL_URL` to ping itself every 10 minutes so a free
instance does not spin down.

Environment variables:

| Key | Value |
| --- | --- |
| `BOT_TOKEN` | Telegram bot token from @BotFather |
| `ADMIN_IDS` | Comma-separated Telegram user IDs allowed to use the bot in private; `admins.txt` in `DATA_DIR` can list one per line |
| `DATA_DIR` | `/data` (ephemeral on Render) |
| `DEFAULT_WORKERS` | `auto` (tunes to container CPU / RAM / thread limit) |
| `DEFAULT_MAX_CHECK` | `3000` |
| `MAX_WORKERS` | Hard ceiling for `/workers` (default `480`) |
| `FAST_MODE` | `1` skips the second HTTPS check (about 2× faster) |
| `TOP_SHOW` | Fastest proxies listed in the chat message (default `5`) |
| `HOST_DISK_MB` | Plan disk in MB, used by `/host` (e.g. `3072`) |
| `AUTO_CHAT_ID` · `AUTO_INTERVAL_MIN` | Optional: re-create an auto schedule on every boot (survives free-tier restarts) |
| `START_DELAY` | Seconds to wait before polling so rolling deploys don't collide |

## Local run

```bash
pip install -r requirements.txt
export BOT_TOKEN="123:abc"
export ADMIN_IDS="123456789"
python proxy_hub.py --bot
```
