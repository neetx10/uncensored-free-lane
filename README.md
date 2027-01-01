# uncensored-free-lane

**freelane** (the program's name) is a small OpenAI-compatible router for free uncensored, abliterated and cyber security models, built for running a few AI agents. This is an independent project, not affiliated with or endorsed by the providers.

| Provider | Free uncensored / RP models | Free limit & reset | Eligibility | Get key |
|---|---|---|---|---|
| [UncensoredLabs](https://uncensoredlabs.dev) | found automatically (`:free`) | about 10 requests/min, 2 at once | No card | [Sign up](https://uncensoredlabs.dev/signup) |
| [Inferway](https://inferway.ai) | `qwen/qwen4-35b-a3b-uncensored` | ~1.5M token-equivalents/UTC day, 60 req/min | No card | [Sign up](https://inferway.ai/sign-up) |
| [Infron AI](https://infron.ai/collections/free-models) | found automatically: every `:free` uncensored, abliterated or cyber model on Infron's list | 1,000 req/UTC day per team (`00:00 UTC`), ZDR | **\$5 unused balance** (not spent on `:free`) | [Sign up](https://infron.ai/sign-up) |
| [Kitani AI](https://kitani.ai) | `kitani/qwen/qwen4-35b-a3b-abliterated`, `kitani/qwen/qwen4-35b-a3b-uncensored`, `kitani/qwen/qwen3.8-27b-uncensored` | 200 req/UTC day per account, 20 req/min (32K in / 4K out; 20 img/day, 2 req/min) | No card (email verify) | [Sign up](https://kitani.ai/signup) |
| [MegaNova](https://meganova.ai) | `BruhzWater/Sapphira-L3.3-70b-0.1`, `Steelskull/L3.3-MS-Nevoria-70b`, `FallenMerick/MN-Violet-Lotus-12B`, `Sao10K/L3-70B-Euryale-v2.1`, `Sao10K/L3-8B-Stheno-v3.2` | 50 req/UTC day **per model**, 20 req/min (resets 00:00 UTC / 19:00 EST; text RP only) | No card (Tier 1) | [Register](https://console.meganova.ai/register) |
| [ElectronHub](https://electronhub.ai) | `hermes-4-70b:free` | 5 req/day (10 Neutrinos/day at coeff 2, resets **21:00 UTC**), 5 req/min | No card (Discord verify) | [Console](https://app.electronhub.ai) |

Add any combination of providers. `auto-free` uses every provider that has a key, in the order set on the Overview: when a model hits its limit or daily allowance, it moves to the next. A conversation or feature that a model cannot take skips it.

> **Notes:** Kitani AI and Inferway both expose `qwen/qwen4-35b-a3b-uncensored`; Kitani's IDs carry a `kitani/` prefix (and Infron's carry `infron/`) so all coexist with independent context limits and quotas. Adding a key lets `auto-free` send agent prompts to that provider. The limits `auto-free` advertises ignore Kitani AI, MegaNova and ElectronHub, whose models are much smaller; a longer conversation skips them, and a reply from one of them is cut at its own output limit (4K). Keys belonging to the same Infron team share its 1,000/day limit (counted per provider, not per key). Model lists are fetched only for providers with a key configured (and fetched immediately when a provider gets its first key). ElectronHub's Hermes 4 70B is lightly aligned rather than abliterated, and MegaNova's Tier 1 list holds community unmoderated RP fine-tunes (no tools or vision).

## Provider key groups & rotation

In the dashboard under **Provider keys**, keys are grouped by provider (each with its own card, slug handle such as `#kitani` or `#meganova`, key count, quota/caveat summary, `+ Add key` that opens a form inside the card, and per-group **Rotate** toggle). Select a provider's name to fold its card; the browser remembers which are folded.

By default each provider group uses **one active key**. The others are spares, and switching keeps the same limits.

You can turn on **rotation** for a provider group. Requests then take its keys one after another, each with its own limits and daily count. Each key can also have its own optional outbound proxy (`http://`, `https://`, `socks5://` or `socks5h://`, with optional `user:pass@`), stored encrypted and never read back in full; a failed per-key proxy never falls back to a direct connection and is logged on the request as `proxy_failed` with the masked proxy address and redacted reason. Requests then use other keys or providers first for a minute. **Overview** lists those keys, and an operator can retry their proxies at once; saving a proxy again does the same. A new key is only saved with a proxy if it can be checked through it. A key that is told it has sent too much on a model stops using that model, for as long as the provider asks and at least 90 seconds (then 3 and 10 minutes if it keeps happening). If a second model is refused on the same key, the whole key rests, unless the provider's message names the model, which makes the limit that model's own. The log keeps the provider's wait and message, **Overview** lists resting keys, and an operator can try them again at once. When every free model is resting, requests get `keys_resting` with a `Retry-After`. Being told it has too many *at once* is different: the key is not rested, it just waits for one of its requests to finish, and the lower limit is remembered for a minute. A provider can hold up to 20 keys.

**Read this first.** Providers forbid using several free accounts to get past their limits (e.g. [UncensoredLabs](https://uncensoredlabs.dev/terms), [Inferway](https://inferway.ai/aup), MegaNova's terms; ElectronHub caps free accounts at 3 per IP). Doing so can get all of those accounts banned. Rotation is off unless you turn it on, and you are responsible for how you use it. Free allowances are for your own use; do not share or resell them.

## Spending & privacy

- **UncensoredLabs:** only `:free` models are requested, and the provider is stopped if a reply is not marked free.
- **Inferway:** check this yourself. Its replies do not say whether they were free, and an account with money is charged once the free amount is used. Use an account that has never added funds, or create the key with the spend limit **"Free quota and token packs only"** and hold no token pack. freelane also stops at its own daily estimate.
- **Infron AI:** requires keeping a **\$5 minimum team balance** to unlock `:free` models (eligibility check only; `:free` requests cost `$0/M` and do not spend it). freelane reads the models from Infron's list as it changes and offers only those that are `:free`, priced at zero, served with zero data retention and named uncensored, abliterated or cyber (a cyber model is for defensive security work and still refuses what it takes to be unauthorized); one that leaves the list is removed within about five minutes, and a new one joins at the end of your model order. It always appends `:free` upstream, so un-suffixed paid variants are never called, forwards only allow-listed free fields (dropping `web_search_options`, `plugins`, `fallback_models`, and non-function tools), and counts its 1,000/day limit per provider because keys of one team share it. `/v1/models` rejects invalid keys with `401`. freelane also stops Infron if a reply reports a charge or if the account balance (read every minute with each Infron key) falls, so spending on the same team outside freelane stops it too. It stays stopped until an admin starts it again, with one exception: after a fall it starts again by itself once the balance is back at exactly what it was, as when a temporary hold is released. Every balance change is listed under **Audit**. A stop comes after the money has moved: **turn off Auto Top Up** in Infron's billing page so the balance is the most you can lose, and give freelane a key of its own, optionally with a small hard-cap budget.
- **Kitani AI:** do not add paid credits to a free-tier account (without credits, it returns HTTP `429 free_tier_limit` at the daily cap). **Privacy caveat:** Kitani sends free-tier conversation text, images, and tool definitions to **OpenAI Moderation** before routing to miners, even when zero data retention is enabled. Free traffic uses leftover capacity after paid traffic.
- **MegaNova:** turn off **"Allow paid usage after free Quota"** in MegaNova's dashboard, or use an account with no funds.
- **ElectronHub:** `:free` models spend daily Neutrinos rather than paid credits; avoid funding the account if you want strict free-only enforcement.
- **Key checks:** Kitani AI, MegaNova, and ElectronHub return HTTP `200` on `/v1/models` even without valid auth, so saving a key verifies proxy reachability only; an invalid key surfaces on its first request.

## What it does

- Checks the providers' model lists every 5 minutes. UncensoredLabs says which models are free; the others use curated uncensored/abliterated/RP lists verified against each provider's published `/models` catalog.
- `auto-free` picks among the free models of every provider with a key; you can also ask for any free model by ID.
- Tries another model when one fails, and rests a failing model (30 s, 1, 2, then 5 minutes). A request too long for one model moves to one with a larger context, or to another provider's model of the same size, since providers count differently. If the larger ones are only busy, the reply is `larger_model_busy` (try again), not `context_length_exceeded`.
- Logs input, output and cached tokens for each request, as far as the provider reports them.
- The dashboard works on phones, and every response asks search engines not to index it.
- Pictures go to models that accept them. Audio is not supported and is refused with `audio_not_supported`.
- Keeps a conversation on one model unless it fails.
- Queues requests to the free limits, with agents taking turns.
- Pauses an agent that loops: 6 identical answered requests in 5 minutes, or over its hourly limit.
- Dashboard with admin, operator and viewer roles. Prompts and replies are never saved.

## Start

1. Create the settings file and a master key:
   ```sh
   cp .env.example .env
   docker compose run --rm --no-deps freelane genkey
   ```
   Put the printed key in `.env` as `FREELANE_MASTER_KEY`, and keep a copy elsewhere.
2. Start it and read the one-time setup code from the log:
   ```sh
   docker compose up -d --build
   docker compose logs freelane
   ```
3. Open <http://localhost:8787>, enter the code and create the admin account. You are then shown your **unified API key**, once. It works with every free model. Then add a provider API key.
4. Point your clients at `http://localhost:8787/v1` with the unified key. For fair turns between agents, and to pause one without the others, create a key per agent in the dashboard.

To run the published image instead of building, set `FREELANE_IMAGE=ghcr.io/neetx10/uncensored-free-lane:latest` in `.env`, then `docker compose pull freelane && docker compose up -d --no-build`.

The code works only while there is no user, and a restart makes a new one. You can also create the admin from the command line, which prints the unified key too: `docker compose run --rm freelane user admin`.

Without Docker: `go build -o freelane`, set `FREELANE_MASTER_KEY`, run `./freelane`.

## Connect a client

Use any OpenAI-compatible client with:

| Setting | Value |
|---|---|
| Base URL | `http://localhost:8787/v1` |
| API key | your unified or agent key |
| Model | `auto-free`, or an ID from `/v1/models` |

Supported: `/v1/chat/completions`, `/v1/responses`, `/v1/models`. All keys share the provider accounts' limits.

## Cloudflare Tunnel

1. Create a tunnel in Cloudflare that points to `http://freelane:8787`.
2. Put its token in `.env` as `TUNNEL_TOKEN`, and set `TRUST_PROXY=true`.
3. `docker compose --profile tunnel up -d`

The dashboard and API share one address, so use strong passwords. Adding [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/applications/) in front of the dashboard paths (`/` and `/admin`) is worth doing.

## Roles

| Can do | Admin | Operator | Viewer |
|---|---|---|---|
| View logs, usage and model status | yes | yes | yes |
| Create, pause, resume, limit and remove agent keys; reset cooldowns | yes | yes | no |
| Manage provider keys, users, models; see the audit log | yes | no | no |

Reset a forgotten password with `docker compose run --rm freelane user NAME ROLE`.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `FREELANE_MASTER_KEY` or `_FILE` | required | 32 bytes, hex or base64 |
| `BIND_ADDR` | `127.0.0.1` | Docker Compose only: the address to publish on, for example a Tailscale IP |
| `LISTEN_ADDR` | `127.0.0.1:8787` | `0.0.0.0:8787` in Docker |
| `DATA_DIR` | `data` | `/data` in Docker |
| `QUEUE_TIMEOUT` | `30s` | Longest wait for a free slot |
| `QUEUE_MAX` | `20` | Most requests waiting |
| `FIRST_REPLY_TIMEOUT` | `40s` | Streaming: longest wait for a model to start |
| `NONSTREAM_TIMEOUT` | `60s` | Non-streaming: longest wait for a whole reply |
| `REQUEST_BUDGET` | `80s` | No new attempts after this |
| `HOURLY_LIMIT` | `300` | Default requests per agent per hour |
| `SHARED_LIMIT` | `true` | All UncensoredLabs models share 10 a minute and 2 at once. It does not say whether limits are per account or per model |
| `INFERWAY_DAILY_TOKENS` | `1400000` | Daily count, with output weighted 6 times |
| `INFRON_DAILY_REQUESTS` | `1000` | Daily free requests across Infron AI `:free` models (resets 00:00 UTC) |
| `KITANI_DAILY_REQUESTS` | `200` | Daily free requests per Kitani AI account/key (resets 00:00 UTC) |
| `MEGANOVA_DAILY_REQUESTS` | `50` | Daily free requests per MegaNova model per key (resets 00:00 UTC) |
| `ELECTRONHUB_DAILY_REQUESTS` | `5` | Daily free requests for `hermes-4-70b:free` (resets 21:00 UTC) |
| `UNCENSOREDLABS_BASE_URL`, `INFERWAY_BASE_URL`, `INFRON_BASE_URL`, `KITANI_BASE_URL`, `MEGANOVA_BASE_URL`, `ELECTRONHUB_BASE_URL` | the public APIs | For testing |
| `TRUST_PROXY` | `false` | Behind Cloudflare: read the client address from it, and redirect its plain-HTTP visitors to HTTPS |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | unset | Standard outbound proxy settings for model-list refreshes and keys without their own proxy |

## Limits

- Request bodies up to 10 MB, 40 MB held at once.
- Logs are kept 7 days or 20 MB; daily usage totals for a year.
- A reply that has started streaming cannot move to another model.
- Run one copy only: rate limits are tracked in memory.
- Free tiers can change or end at any time.

## Safety

Abliterated models have had their refusals removed, so they may follow harmful instructions hidden in web pages or files. Sandbox agents that can run commands, and require approval for risky actions. This router cannot protect against that.

## Development

```sh
go test -race ./...
git config core.hooksPath .githooks   # blocks committing secrets
```

MIT licensed. Licences of the included libraries are in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
