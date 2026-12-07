# Changelog

## 1.0.0

First public release.

- Single-file tester with a local web dashboard (`python v2ray_suite.py`) and a command-line mode (`--cli`).
- Tests vmess, vless, trojan and shadowsocks configs through a real Xray core: ping, packet loss, optional speed test.
- Blackout mode for unstable or shut-down networks: gentle, round-based, live saving, cached downloads, end-of-run retries.
- Two-step offline workflow: fetch with a VPN, test without one.
- Subscription leaderboard: per-source success statistics with recency weighting and network labels; sort, pick the best N, forget.
- Telegram channels as sources (`@name`), read through the public web preview, optionally following subscription links in posts.
- Dashboard: live log and progress, live table of working configs with copy, full results table.
- Local-only web server with a per-launch token and Host-header check.
- Fixed values that start with a dash (such as `--sort=-speed`) being rejected when launched from the GUI.
