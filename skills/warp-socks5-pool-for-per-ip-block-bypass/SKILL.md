---
name: "WARP SOCKS5 Pool for Per-IP Block Bypass"
description: "Use when a target firewall (cPHulk/CSF or similar) has blocked your testing IP and you need a free, rootless pool of rotating egress IPs to continue authorized brute-force or probing."
tags: ["warp","wireproxy","wgcf","socks5","ip-rotation","cpanel","brute-force","firewall-bypass"]
source: "auto"
created: "2026-12-20T08:12:24.920Z"
updated: "2026-12-20T08:12:24.920Z"
---
# WARP SOCKS5 Pool for Per-IP Block Bypass

## When to use

- A target has rate-limited or fully blocked your source IP (all ports `filtered`, or HTTP returns `000`) after a burst of failed logins — typical of cPHulk / CSF / fail2ban.
- You need many distinct egress IPs for authorized credential testing or endpoint probing, without a commercial proxy subscription and without root.
- You want per-attempt IP rotation so a low brute-force threshold never trips.

Do **not** use this to bypass a block you were not authorized to work around; confirm scope first.

## Prerequisites

- Linux host, no root required (this is the whole point — no `/dev/net/tun`, no `wg-quick`).
- `curl`, `python3`, `jq`.
- Two binaries fetched into a working dir (e.g. `loot/vpn/bin/`):
  - `wgcf` v2.3.1 — registers a free Cloudflare WARP account and emits a WireGuard profile.
  - `wireproxy` v1.1.3 — userspace WireGuard that exposes a local SOCKS5 listener.
- A wordlist / target list for the actual testing.

## Steps

### 1. Register WARP accounts and generate WireGuard profiles

```bash
mkdir -p loot/vpn/{bin,profiles,out} && cd loot/vpn
./bin/wgcf register --accept-tos
./bin/wgcf generate            # writes wgcf-profile.conf
```

Register a second account into a separate profile dir (`profiles/acct2/`) so you can compare egress. Keep `wgcf-account.toml` out of any public repo — it holds WARP credentials.

### 2. Build wireproxy configs (one per instance)

Each instance needs its own SOCKS5 port and its own WireGuard endpoint. A generator script (`make-wireproxy-conf.py`) that takes `(profile, socks_port, endpoint_ip, endpoint_port)` and writes:

```ini
[Interface]
PrivateKey = <from wgcf-profile.conf>
Address = 172.16.0.2/32
DNS = 1.1.1.1

[Socks5]
BindAddress = 127.0.0.1:25344

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
Endpoint = 188.114.98.1:2408
AllowedIPs = 0.0.0.0/0
```

### 3. Probe WARP endpoints to find live ones

Cloudflare's WARP ingress endpoints are `162.159.192.x:2408`, `162.159.193.x:2408`, and `188.114.96-98.1:2408`. Many are dead. Probe each by starting a wireproxy instance on a scratch port and checking egress:

```bash
curl -s --max-time 20 --socks5-hostname 127.0.0.1:$PORT https://api.ipify.org
```

Record `port -> endpoint -> egress IP`. In the observed run, 10/12 endpoints came up and yielded **7 unique egress IPs** (all in the `104.28.x.x` range). Dead endpoints seen: `162.159.192.2/3/11/12/13/20`, `162.159.193.1`.

### 4. Wrap it in a pool manager

`pool.sh` with `start | stop | status | ips | rotate`:

- `start` — launch one wireproxy per live endpoint on `127.0.0.1:25344..25355`.
- `status` — report up/down per port (expect e.g. `up: 10/12`).
- `ips` — print `port -> endpoint -> egress IP` for every live instance.
- `rotate` — restart instances to pick up new endpoints / drop burned ones.
- `stop` — kill all wireproxy processes.

### 5. Verify the pool actually escapes the block

```bash
# egress is WARP, not your real IP
curl -s --socks5-hostname 127.0.0.1:25344 https://api.ipify.org

# target reachable via WARP while direct is still filtered
curl -s -o /dev/null -w '%{http_code}\n' --socks5-hostname 127.0.0.1:25346 https://mail.target:2083/
curl -s -o /dev/null -w '%{http_code}\n' --max-time 20 https://mail.target:2083/   # expect 000
```

### 6. Brute-force through the pool with per-attempt rotation

`cpanel_brute_warp.py`:

- Iterates the cartesian product of users × passwords (e.g. 25 × 33 = 825 pairs).
- For each attempt, picks the **next SOCKS5 port round-robin** so consecutive attempts come from different egress IPs.
- Writes a TSV: `user \t pass \t http_code \t verdict \t elapsed_ms \t port`.
- Verdicts: `SUCCESS`, `FAIL`, `ERR` (timeout / `000` / connection reset).

Run it, then retry only the errored pairs:

```bash
python3 cpanel_brute_warp.py --pairs pairs.tsv --out out/cpanel_brute_warp.tsv
python3 retry_pairs.py --in out/cpanel_brute_warp.tsv --out out/retry.tsv   # repeat until ERR -> 0
```

`retry_pairs.py` filters rows with verdict `ERR`, re-attempts them across the pool, and appends resolved rows to `out/resolved_pairs.tsv`. Loop it (retry2, retry3, …) until `resolved == total`.

### 7. Detect and rotate out burned egress IPs

After a few hundred attempts, individual egress IPs get blocked. Detect by probing the target from every port:

```bash
for p in $(seq 25344 25355); do
  ip=$(curl -s --max-time 10 --socks5-hostname 127.0.0.1:$p https://api.ipify.org)
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 --socks5-hostname 127.0.0.1:$p https://mail.target:2083/)
  echo "port $p egress $ip target=$code"
done
```

Any port returning `000` while others return `200` is burned — drop it from the rotation list (`pool.sh rotate` or edit the port list) and continue.

## Verification

- `pool.sh status` → majority of instances up (10/12 in the observed run).
- `curl --socks5-hostname 127.0.0.1:<port> https://api.ipify.org` returns a `104.28.x.x` address, not your real IP.
- Target panel returns `200` via WARP while the direct request still returns `000`/filtered.
- Brute-force TSV shows `resolved == total` after retries, with a verdict breakdown (e.g. 861 FAIL + 191 ERR → all resolved, 0 SUCCESS).
- Uniform `401` + "The login is invalid" across all pairs confirms no user enumeration leak.

## Pitfalls

- **Egress IP is determined by the endpoint, not the account.** Two separately registered WARP accounts produced the *same* egress IP. Rotating accounts buys you nothing — rotate **endpoints**.
- **Many endpoints are dead.** Probe before wiring them into the pool; a dead endpoint just yields `000` and looks like a burned IP.
- **IP burn is real and fast.** One egress went `000` after ~800 attempts while six others stayed `200`. cPHulk thresholds are low — always rotate per attempt and re-check liveness periodically.
- **`ERR` rows are not failures.** Timeouts and `000` must be retried separately; counting them as FAIL understates coverage. Loop `retry_pairs.py` until zero remain.
- **Direct IP stays blocked.** The pool does not unblock your real IP; keep all target traffic on `--socks5-hostname` (note: `--socks5-hostname` resolves DNS through the proxy, `--socks5` does not).
- **No root, no TUN.** Use `wireproxy`, not `wg-quick`; `wg-quick` needs `/dev/net/tun` and root.
- **Credentials in the tree.** `profiles/wgcf-account.toml` contains WARP account credentials — exclude it from commits.
- **Clean up.** The pool keeps 10+ processes alive; `./pool.sh stop` when finished.
- **Report the bypass as a finding.** Document the pool, the burned-IP observation, and the brute-force coverage (attempts, resolved, hits) in the engagement report and `UNTESTED.md` so remaining surfaces (e.g. WHM `:2087`, IMAP `:993/:995`) are tracked.
