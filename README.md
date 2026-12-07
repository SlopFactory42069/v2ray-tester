# V2Ray Suite

Bulk-test thousands of v2ray / xray configs for **ping, packet loss and speed**, rank your subscription sources by how many of their configs actually work, and pull configs from **Telegram channels** - all from one Python file with a local web dashboard.

Built for bad networks: it has a **blackout mode** for shut-down or heavily filtered connections, where free configs only live for a short time and every minute counts.

- One file: `v2ray_suite.py` (tester + web server + dashboard). No build step.
- Real tests: every config is run through an actual [Xray-core](https://github.com/XTLS/Xray-core), not just pinged.
- Works from a browser dashboard on `127.0.0.1`, or fully from the command line.

---

## Contents

1. [Features](#features)
2. [Install](#install)
3. [Quick start](#quick-start)
4. [Recommended workflows](#recommended-workflows)
5. [The dashboard](#the-dashboard)
6. [Sources](#sources)
7. [Telegram channels](#telegram-channels)
8. [Subscription leaderboard](#subscription-leaderboard)
9. [Blackout mode](#blackout-mode)
10. [How a test works](#how-a-test-works)
11. [Settings reference](#settings-reference)
12. [Command line](#command-line)
13. [Output files](#output-files)
14. [Security and privacy](#security-and-privacy)
15. [Troubleshooting](#troubleshooting)
16. [Known limitations](#known-limitations)

---

## Features

- **Protocols:** `vmess://`, `vless://`, `trojan://`, `ss://`.
- **Transports and security:** tcp, ws, grpc, httpupgrade, xhttp, h2, kcp; tls and reality.
- **Sources:** subscription URLs (plain or base64), local files, single links, stdin, and **Telegram channels** (`@name`).
- **Measures:** ping, packet loss over several probes, and an optional download-speed test.
- **Quick TCP reachability filter** before the expensive Xray test, so dead hosts don't waste time.
- **Blackout mode:** gentle on weak links, tests in small rounds, saves each working config the moment it is found, caches downloads, retries failures at the end.
- **Two-step offline workflow:** fetch subscriptions while you have a VPN, test later without one.
- **Subscription leaderboard:** success percentages per source, recorded across runs and sortable in the app, with one-click "use the best N as sources".
- **Memory between runs:** configs that worked before are tested first and marked in the results.
- **Live dashboard:** log, progress, a live table of working configs, copy-to-clipboard, full results table.
- **Safe by default:** the web server only listens on localhost and rejects requests without a per-launch token.

---

## Install

Requirements: **Python 3.9 or newer** (developed and tested on 3.12) and one package.

```bash
pip install -r requirements.txt
# or:  pip install "requests[socks]"
```

**Xray-core** is found automatically in this order: `--xray PATH`, `xray` on your `PATH`, next to `v2ray_suite.py`, then `~/.cache/v2ray-tester/`. If none exists, the latest release is downloaded from GitHub on first use. If GitHub is not reachable from your network, download Xray-core manually from <https://github.com/XTLS/Xray-core/releases> and either put the `xray` binary next to the script or set it in the **Xray binary** field.

---

## Quick start

```bash
python v2ray_suite.py
```

This starts the dashboard and opens `http://127.0.0.1:8765` in your browser (`--port N` to change the port, `--no-browser` to not open it). Then:

1. Paste subscription URLs, links or `@telegram_channels` into **Sources**, one per line.
2. Tick **Blackout mode** if your network is unstable or shut down.
3. Press **Start**. Working configs appear live in the **Working** tab.
4. Select rows and press **Copy selected**, or download `working.txt`.

Command-line equivalent:

```bash
python v2ray_suite.py --cli https://example.com/sub.txt @some_channel --blackout
```

Close the terminal window or press `Ctrl+C` to quit the dashboard.

---

## Recommended workflows

### 1. Normal run (stable connection)

Add your sources, leave **Blackout mode** off, press Start. You get ping, loss and (unless disabled) speed for every config that answers, sorted by your **Sort by** setting.

### 2. Blackout: fetch with a VPN, test without one

When you can't download subscriptions during the shutdown, split the job:

1. **Before / while you have access:** choose **1. Fetch only** and press Start (VPN on). This downloads every subscription (and Telegram channel) and saves all configs to `results/configs.txt`, grouped by source.
2. **During the shutdown:** choose **2. Test saved configs.txt**, tick **Blackout mode**, press Start (VPN off). The Sources box is ignored in this mode; every config in `configs.txt` is tested.

### 3. Finding the best sources over time

1. Run tests regularly. Every finished run adds one record per source to `results/sub_stats.json`.
2. Open the **Subscriptions** tab and sort by **Score**.
3. Press **Use best N as sources** (default N = 5), then Start. Later runs only spend time on sources that actually produce working configs.
4. Use **Forget selected** to remove sources you've given up on.

### 4. Telegram channels

Add channel names to **Sources** (`@name`, `tg:name` or `https://t.me/name`). Each channel becomes its own row in the leaderboard, so you can see which channels are worth following. See [Telegram channels](#telegram-channels).

---

## The dashboard

**Header:** version, run status (Idle / Running / Finished / Ended), quick downloads of `working.txt`, `results.csv` and `configs.txt`, **Open folder** (opens the output folder on the machine running the program), **Stop** and **Start**.

**Cards:** number of working configs found, elapsed time, and progress (current round, current phase, and a progress bar).

**Left panel**

- **Run tab:** what to do (fetch + test / fetch only / test saved), the Sources box with **Add file(s)...** and **Clear**, blackout and live saving, Telegram options, filtering and output.
- **Advanced tab:** ping and loss settings, speed test settings, and the blackout tuning values (dimmed when Blackout mode is off).
- Settings are saved automatically to `v2ray_suite_settings.json` next to the script. Hover any label for a tooltip.

**Right panel tabs**

| Tab | What it shows |
| --- | --- |
| **Log** | Live output of the run. Found configs are green, warnings amber. |
| **Working** | Live table of working configs: name, protocol, host:port, ping, loss, speed, "Before" star (worked in an earlier run), time found, source. Click a header to sort, click rows to select, filter box, **Copy selected** / **Copy all**. |
| **Subscriptions** | The leaderboard. See [below](#subscription-leaderboard). |
| **All results** | `results.csv` as a table with filters: Responded, Failed or All (first 3000 rows are shown). |

---

## Sources

One entry per line in the Sources box (or as arguments on the command line):

| Source | Example |
| --- | --- |
| Subscription URL (plain or base64) | `https://example.com/sub.txt` |
| Single config link | `vless://...`, `vmess://...`, `trojan://...`, `ss://...` |
| Local file with configs, a base64 subscription, or a list of subscription URLs / channels (one per line) | `C:\configs\mine.txt` |
| Telegram channel | `@some_channel`, `tg:some_channel`, `https://t.me/some_channel` |
| Standard input (command line only) | `-` |

Use **Add file(s)...** to upload a file from your computer through the browser; it is copied to `results/uploads/` and added as a source. Duplicate configs across sources are removed automatically (the first source that contains a config gets the credit).

---

## Telegram channels

Channels are read through Telegram's **public web preview** (`https://t.me/s/<channel>`) - no login, no API key.

- Posts are read newest first, page by page (about 20 posts per page), until **Posts to read per channel** is reached or the channel runs out.
- All `vless://`, `vmess://`, `trojan://` and `ss://` links in the posts are collected.
- Unless disabled, **subscription-looking links in posts** are downloaded too (up to 15 per channel). Links to `t.me`, Instagram, YouTube, X/Twitter, WhatsApp, Facebook, app stores and similar sites are skipped. Configs found this way are credited to the channel.
- Up to six channels are downloaded in parallel. Results are cached, and the cached copy is used if a channel can't be reached later (in blackout mode / fetch-only).
- Each channel appears in the leaderboard as `tg:<name>`.

Things that won't work: private channels, channels with the web preview turned off, channels that only post images, and configs hidden behind buttons. If `t.me` is blocked on your network, fetch channels while you have access (see workflow 2).

---

## Subscription leaderboard

Every finished (or stopped) run appends one record per source to `<output folder>/sub_stats.json`:

- how many configs were **tested**, how many **passed** (answered with loss within the limit), and the other counts shown in `sources.csv`;
- the time of the run, whether it was a blackout run, and your **Network label**;
- or a download error, if the source couldn't be fetched.

The last 60 runs per source are kept. Statistics are never deleted by removing a source from the Sources box, deleting its file, or adding new sources. Only **Forget selected** removes them. Sources you've added but never tested show up as empty rows.

**Columns** (click a header to sort):

| Column | Meaning |
| --- | --- |
| **Subscription** | The source (URL, file path or `tg:channel`). |
| **Score** | Conservative estimate of the success rate: the lower bound of a 95% confidence interval (Wilson score) on passed / tested, with older runs weighted less. Small samples are scored low, so 3 of 3 doesn't outrank a long track record. **Sort by this to pick the best sources.** |
| **Last run** | passed / tested in the most recent run, as a percentage. |
| **Recent** | Recency-weighted success rate (see the Recency setting). |
| **Overall** | All runs pooled. |
| **Passed / tested** | Counts from the most recent run. |
| **Best** | Most working configs in a single run. |
| **Runs** | Number of recorded runs. |
| **DL fails** | Times the source couldn't be downloaded. |
| **Last tested** / **Last had a working** | Time of the latest run, and of the latest run that produced at least one working config. |

**Toolbar:** *Recency* (off, or half-life of 6 h / 24 h / 3 days / 7 days), *Network* filter (by the label you entered), **Use selected as sources** (replace the Sources box), **Add selected**, **Use best N as sources**, **Forget selected**, **Refresh**.

Notes: "tested" includes configs that were unreachable. Configs that appear in several sources are credited to the first one listed. Testing previously-working configs first (known-first) slightly favours sources you've used before. Percentages from runs stopped early are based only on the configs that were actually tested.

---

## Blackout mode

Tick **Blackout mode** (CLI: `--blackout`) for unstable, throttled or shut-down networks. Compared to a normal run it:

- tests **gently**: few parallel Xray processes and probes, long timeouts, a pause between probes;
- works in **small rounds**: TCP check a slice of configs, test those through Xray, then the next slice, so the first results appear within seconds instead of after the whole list;
- **saves and prints every working config the moment it is found** (`working.txt`) and keeps `results.html` / `results.csv` refreshed while running;
- tests **previously-working configs first**, then the fastest-connecting ones, mixing configs from all sources so each gets sampled early;
- **caches downloads** and uses the cached copy of a subscription if the download fails;
- **skips the speed test** (it is slow and the link may vanish; **Keep the speed test in blackout mode** turns it back on);
- counts a config as working if **any** probe succeeds (max loss 100% by default);
- **retries failures** at the end, and re-checks configs that looked unreachable once more with a longer timeout, in case the failure was temporary.

Any value you change yourself in the other tabs still wins over the blackout defaults. The blackout values themselves are tunable in the Advanced tab (see [Blackout settings](#blackout-settings-advanced-tab)).

Tips: lower **Round size** (for example 30-40) to see the first result sooner; raise **TCP parallel** if your connection copes (too high makes good hosts time out); use **Stop after N working** if you only need a few configs; use the leaderboard to test only your best sources.

---

## How a test works

1. **Collect:** read sources, extract links, drop unsupported or duplicate ones, and (optionally) put configs that worked before first.
2. **TCP check:** for each config, DNS lookup + TCP connect to its host and port. Hosts that don't answer are marked *unreachable* and skipped (disable with **Skip quick TCP reachability check**).
3. **Xray test:** reachable configs are grouped into batches. Each batch runs in one Xray process with every config as its own local proxy. Through each proxy the program fetches the latency URL(s) several times (**Probes**). **Ping** is the response time, **loss** is the share of failed probes. A config that never answers is *dead*.
4. **Speed test (optional):** the lowest-ping configs that are within the loss limit download a file for a few seconds to measure speed.
5. **Rank and write:** configs are *working* if they answered and their loss is within **Max loss %**. They are sorted by your **Sort by** setting and written to `working.txt`, `results.csv` and `results.html`, and the history and leaderboard are updated.

Statuses in `results.csv`: `ok` (answered), `dead` (reachable but never answered), `unreachable` (failed the TCP check), plus a few error states with a reason in the `error` column.

---

## Settings reference

Every setting exists in the dashboard and as a command-line flag. The dashboard shows each setting's label; hovering it shows the same description as below. Numeric settings must be non-negative numbers; ones that can't be zero are checked before the run starts.

### Blackout / live saving (Run tab)

| Setting | Flag | Default | What it does |
| --- | --- | --- | --- |
| Blackout mode - for unstable / shut-down networks | `--blackout` | off | Gentle on the connection (few parallel tests, long timeouts, retries), tests in small rounds, saves and prints each working config the moment it is found, keeps results.html/csv fresh while running, caches downloaded subscriptions, skips the speed test and retries failures at the end. Values you change yourself in the other tabs still win. |
| Save & print each working config instantly (live) | `--live` | on | Appends every working config to working.txt as soon as it is found. Always on in blackout mode. (The dashboard has this on by default; on the command line it is off unless you pass `--live` or `--blackout`.) |
| Keep the speed test in blackout mode | `--with-speed` | off | Blackout mode skips the speed test by default (slow, and the link may vanish). |
| Stop after N working | `--stop-after N` | `0` | Stop the whole test as soon as this many working configs were found (0 = never). |

### Telegram channels (Run tab)

| Setting | Flag | Default | What it does |
| --- | --- | --- | --- |
| Posts to read per channel | `--tg-posts N` | `100` | Add channels to Sources as @name, tg:name or https://t.me/name. Each channel is read through its public web preview, newest posts first, until this many posts are collected. |
| Don't follow subscription links in posts | `--tg-no-follow` | off | By default, subscription-looking links found in posts (not t.me / social links) are downloaded too, up to 15 per channel, and their configs are credited to the channel. |

### Filtering & output (Run tab)

| Setting | Flag | Default | What it does |
| --- | --- | --- | --- |
| Sort by | `--sort ORDER` | `loss,speed,ping` | Priority order of loss, ping, speed. Prefix a key with - to reverse it. |
| Top N | `--top N` | `0` | Only write the best N configs to working.txt (0 = all). |
| Max loss % | `--max-loss N` | `50` | Configs with more packet loss than this are dropped from the speed test and working.txt. |
| Test first N | `--limit N` | `0` | Only test the first N configs (0 = all). Handy for a quick trial. |
| Output folder | `--out DIR` | `results` | Where results.html, results.csv, working.txt and sources.csv are written. |
| Xray binary | `--xray PATH` | (empty) | Leave empty to auto-detect / auto-download Xray. |
| Network label | `--label TEXT` | (empty) | Free text saved with each run in the subscription statistics, e.g. 'Home ISP' or 'Mobile data'. The Subscriptions tab can then show the ranking for one network only. |
| Test configs that worked in earlier runs first | `--known-first` | off | The program remembers which configs worked (results/history.json) and tests those first - they are the likeliest to work again. Always on in blackout mode. |
| Don't remember results between runs | `--no-history` | off | Turns off history.json: no known-first ordering and no 'worked before' info in the results. |
| Don't add ping/loss/speed to link names | `--no-label` | off | Keep the original names in working.txt. |

### Ping & packet loss (Advanced tab)

| Setting | Flag | Default | What it does |
| --- | --- | --- | --- |
| Probes | `--probes N` | `5` | Requests per config for ping/loss. More = more accurate loss figure, slower. |
| Timeout (s) | `--timeout N` | `5` | Seconds to wait for each probe. |
| Configs / Xray | `--batch N` | `40` | Configs per Xray process. |
| Xray parallel | `--batches N` | `2` | How many Xray processes run in parallel. |
| Latency URL(s) | `--url TEXT` | `http://cp.cloudflare.com/generate_204,http://www.gstatic.com/generate_204` | URL fetched through each config to measure latency. Several can be given, separated by commas: if the first fails on a config, the next one is tried (a limited number of times) before the config is judged dead. |
| Skip quick TCP reachability check | `--no-prefilter` | off | Test every config in Xray, even ones whose port doesn't answer. |

### Speed test (Advanced tab)

| Setting | Flag | Default | What it does |
| --- | --- | --- | --- |
| Seconds each | `--speed-time N` | `6` | How long to download per config. |
| Test top N | `--speed-top N` | `100` | Speed-test only the N lowest-ping working configs. |
| Parallel | `--speed-workers N` | `3` | Parallel speed tests. More = less accurate numbers. |
| Download URL | `--speed-url TEXT` | `https://speed.cloudflare.com/__down?bytes=50000000` | File downloaded to measure speed. |
| Skip the speed test (ping + loss only, much faster) | `--no-speed` | off | Skip the speed test entirely. Results are ping + loss only, which is much faster. |

### Blackout settings (Advanced tab) (Advanced tab)

Used only when **Blackout mode** is on. Leave a flag out on the command line and the built-in value shown here is used. **Reset blackout settings to defaults** restores them.

| Setting | Flag | Default | What it does |
| --- | --- | --- | --- |
| Probe timeout (s) | `--bo-timeout N` | `15` | Seconds to wait for each probe. Higher = more patient with slow links. |
| Probes / config | `--bo-probes N` | `3` | Requests per config. Any single success makes a config count as working. |
| Configs / Xray | `--bo-batch N` | `15` | Configs handled by one Xray process. Smaller = gentler. |
| Xray parallel | `--bo-batches N` | `1` | Xray processes running at once. |
| Parallel probes | `--bo-workers N` | `6` | Probes running at once inside one Xray process. Lower = gentler on a weak connection. |
| Max loss % | `--bo-max-loss N` | `100` | Configs with more packet loss than this are not counted as working. 100 = any response counts. |
| TCP timeout (s) | `--bo-tcp-timeout N` | `8` | Time limit (DNS lookup + connect) for the quick reachability check. |
| TCP parallel | `--bo-tcp-workers N` | `60` | Reachability checks running at once. |
| TCP tries | `--bo-tcp-tries N` | `2` | Attempts before a config is dropped as unreachable. |
| Round size | `--bo-slice N` | `120` | Configs per round (TCP check, then ping test). Smaller = first results sooner. 0 = all at once. |
| Download timeout (s) | `--bo-dl-timeout N` | `60` | Time limit for downloading a subscription. |
| Download tries | `--bo-dl-tries N` | `3` | Download attempts per subscription (a cached copy is used if all fail). |
| Pause between probes (s) | `--bo-probe-gap N` | `0.5` | Wait between probes of the same config. |
| Refresh html/csv every (s) | `--bo-snapshot N` | `45` | How often results.html / results.csv are refreshed while testing. 0 = only at the end. |
| Recheck unreachable (max) | `--bo-recheck-max N` | `1500` | At the very end, TCP-check up to this many configs that looked unreachable once more (longer timeout) and test those that answer now. Guards against temporary failures. 0 = off. |
| Don't test previously-working configs first | `--bo-no-known-first` | off | Normally configs that worked in earlier runs are tested first. |
| Skip the retry pass at the end | `--bo-no-retry` | off | Normally configs that failed get one more try after the main pass. |
| Don't test fastest-connecting configs first | `--bo-no-fast-first` | off | Normally configs with the quickest TCP handshake are tested first. |
| Don't mix configs from different subscriptions | `--bo-no-interleave` | off | Normally configs are taken from all subscriptions in turn so each gets tested early. |


### Command-line-only settings

These normal-mode tuning flags have no dashboard field (blackout mode has its own versions in the Advanced tab):

| Flag | Default | What it does |
| --- | --- | --- |
| `--workers N` | 0 | Parallel probes inside one Xray process (0 = the whole batch at once). |
| `--tcp-timeout S` | 3 | Seconds for the TCP reachability check. |
| `--tcp-workers N` | 200 | Parallel TCP checks. |
| `--tcp-tries N` | 1 | TCP attempts before a config is dropped. |
| `--slice N` | 0 | Test in rounds of N configs (TCP check, then ping) so results appear early (0 = all at once). |
| `--retry-dead` | off | Try the configs that failed once more at the end. |
| `--recheck-max N` | 0 | At the end, re-check up to N configs that failed the TCP check with a longer timeout and test those that answer now (0 = off). |
| `--fetch-only` | off | Only download the sources and save `configs.txt` (the dashboard's "Fetch only" option). |

Without any sources on the command line, the tester uses the saved `<out>/configs.txt`.

---

## Command line

```text
python v2ray_suite.py                      start the dashboard (--port N, --no-browser, --version)
python v2ray_suite.py --cli [options] [sources ...]
python v2ray_suite.py --cli --help         every option
```

Examples:

```bash
# quick normal run, ping + loss only
python v2ray_suite.py --cli https://example.com/sub.txt --no-speed

# step 1 of the offline workflow (VPN on): download everything, save configs.txt
python v2ray_suite.py --cli --fetch-only @channel_one @channel_two https://example.com/sub.txt

# step 2 (VPN off): test the saved configs in blackout mode, stop after 20 working ones
python v2ray_suite.py --cli --blackout --stop-after 20 --label "Mobile data"

# only the best 50 results, fastest first
python v2ray_suite.py --cli configs.txt --top 50 --sort=-speed
```

Pass option values with `=` (for example `--sort=-speed`) when they start with a dash. The dashboard always does this for you.

---

## Output files

Everything is written to the **Output folder** (default `results/` next to where you start the program).

| File | Contents |
| --- | --- |
| `working.txt` | The working configs, one link per line, names relabelled with ping / loss / speed (unless **Don't add ping/loss/speed to link names**). In live / blackout mode it is appended as configs are found. The previous run's list is archived first (last 10 kept in `history/`). |
| `results.html` | Self-contained report of the run. |
| `results.csv` | Every tested config: name, protocol, host, port, ping_ms, loss_pct, speed_mbps, status, error, source, worked_last_time, first_ok, last_ok, fails_since, link. |
| `sources.csv` | Per source: links found, unsupported, duplicates, unique tested, reachable, responded, passed, read error. |
| `configs.txt` | Written by **Fetch only**: all downloaded configs, grouped by source with `# source:` markers, ready for **Test saved configs.txt**. |
| `sub_stats.json` | Per-source run history for the leaderboard. |
| `history.json` | Memory of which configs worked, when, and their current failure streak (a config is forgotten after 20 failed runs in a row). |
| `live.jsonl` | Each working config as a JSON line, used by the live Working tab. |
| `uploads/` | Files added with **Add file(s)...**. |

Other locations: `v2ray_suite_settings.json` (dashboard settings, next to the script) and `~/.cache/v2ray-tester/` (downloaded Xray, cached subscriptions and Telegram channels).

---

## Security and privacy

- **Free configs are untrusted.** Whoever runs a server can see or modify traffic that isn't end-to-end encrypted. Prefer TLS / Reality configs, and don't log in to anything sensitive over a free config.
- **The dashboard is local only.** It binds to `127.0.0.1`, checks the `Host` header, and requires a random per-launch token on every request, so other websites in your browser can't control it.
- **Nothing is uploaded anywhere.** The program contacts your sources, the test URLs you configure (Cloudflare and Google connectivity endpoints by default), `t.me` for channels, and GitHub once to download Xray if it is missing.
- Settings, results and history stay on your machine in the folders listed above.

---

## Troubleshooting

| Problem | What to try |
| --- | --- |
| `Missing dependency` | `pip install "requests[socks]"` |
| "Xray not found, downloading..." fails | GitHub is unreachable: download Xray-core manually, put `xray` next to the script or set **Xray binary**. |
| Port 8765 is in use | The program picks the next free port automatically, or use `--port N`. The address is printed in the terminal. |
| 0 configs from a Telegram channel | The channel may be private, missing, or have its web preview off; `t.me` may be blocked (fetch with a VPN); or the posts contain no configs. The log shows the reason. |
| Everything is "unreachable" | Your connection may be fully down, or the TCP timeout is too short for your network. In blackout mode try a larger **TCP timeout** and **TCP tries**; the end-of-run recheck also retries them. |
| Many configs time out that should work | Too much parallelism for your link. Lower **TCP parallel**, **Xray parallel** and **Parallel probes**. |
| Stop takes a while | In-flight connections have to time out. The process is force-killed after 30 seconds; partial results are written. |
| "Test saved configs.txt" says the file is missing | Run **1. Fetch only** first. |
| The Working tab is empty | Make sure **Save & print each working config instantly (live)** is ticked (always on in blackout mode), or check **All results** after the run. |
| Copy button does nothing | Select rows first (click them). The browser needs to allow clipboard access on `127.0.0.1`. |

---

## Known limitations

- The Telegram reader depends on the structure of Telegram's public web preview; if Telegram changes it, the reader may need an update.
- In **Test saved configs.txt** mode the Sources box is ignored; all configs in `configs.txt` are tested.
- Leaderboard percentages credit duplicated configs to the first source only, and are only as good as the runs behind them (look at **Runs** and **Passed / tested**).
- The dashboard has no authentication beyond the local token; don't expose its port to other machines.
- Tested on Windows and Linux. macOS should work but has not been tested.
