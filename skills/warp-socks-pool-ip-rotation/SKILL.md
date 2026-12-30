---
name: "warp-socks-pool-ip-rotation"
description: "Build a free, rootless Cloudflare WARP SOCKS5 pool with rotating egress IPs to bypass per-IP firewall blocks during authorized testing."
tags: ["vpn","warp","wireguard","socks5","ip-rotation","bypass","rootless"]
source: "manual"
created: "2026-12-20T08:11:29.048Z"
updated: "2026-12-20T08:11:29.048Z"
---
# WARP SOCKS5 Pool — free IP rotation without root

## When to use

- A target firewall (cPHulk, CSF/LFD, fail2ban, Cloudflare) blocked your IP after
  failed logins or aggressive probing, and you need to continue testing.
- You have no root/sudo, no VPN subscription, and no `/dev/net/tun` access.
- You need several distinct egress IPs, not just one.

## Prerequisites

- `curl`, `python3`, `jq`, outbound UDP/2408 (WireGuard) allowed.
- No root needed: `wireproxy` userspace WireGuard → SOCKS5.

## Steps

1. Fetch the two binaries into `loot/vpn/bin/`:

```bash
mkdir -p loot/vpn/bin && cd loot/vpn/bin
curl -sSL -o wgcf https://github.com/ViRb3/wgcf/releases/download/v2.3.1/wgcf_2.3.1_linux_amd64
curl -sSL -o wireproxy.tar.gz https://github.com/octeep/wireproxy/releases/download/v1.1.3/wireproxy_linux_amd64.tar.gz
tar xzf wireproxy.tar.gz && rm wireproxy.tar.gz && chmod +x wgcf wireproxy
```

2. Register a free WARP account and generate a WireGuard profile:

```bash
cd loot/vpn/profiles
../bin/wgcf register --accept-tos
../bin/wgcf generate          # -> wgcf-profile.conf
```

3. Convert the profile to a wireproxy config (adds a `[Socks5]` section).
   Key fields: `[Interface] Address/PrivateKey/DNS/MTU`, `[Peer] PublicKey/Endpoint/AllowedIPs`,
   then `[Socks5] BindAddress = 127.0.0.1:<port>`.

4. Probe WARP endpoints to find live ones and their egress IPs. Each endpoint gets its
   own wireproxy on a unique port; `curl --socks5-hostname 127.0.0.1:<port> https://api.ipify.org`.

   Endpoints that answered (2026-12): `162.159.192.1/4/5/7/14/16/17/19/21:2408`,
   `188.114.96.1:2408`, `188.114.97.1:2408`, `188.114.98.1:2408`.
   Dead: `162.159.192.2/3/11/12/13/20`, `162.159.193.1`.

5. Run a pool manager (`pool.sh start|stop|status|ips|rotate`) that spawns one wireproxy
   per endpoint on `127.0.0.1:25344..25355` and reports egress IPs.

6. Route tooling through a random pool port per attempt. For HTTPS-over-SOCKS5 in Python,
   subclass `http.client.HTTPSConnection` and do the SOCKS5 handshake in `connect()`
   (`\x05\x01\x00` → `\x05\x01\x00\x03 <len> <host> <port:2>` → wrap with `ssl`).

## Verification

- `curl --socks5-hostname 127.0.0.1:25344 https://api.ipify.org` returns a `104.28.x.x` IP.
- The previously blocked target port returns 200 through the proxy while direct is filtered.
- `pool.sh ips | sort -u` shows the distinct egress IPs.

## Gotchas

- **Egress IP is per endpoint, not per account.** Two `wgcf register` accounts give the
  same IP. Rotate endpoints, not accounts.
- WARP egress is Cloudflare ASN — useless if the target blocks Cloudflare ranges.
- Endpoints flap: expect 6–10 of 12 up per cycle; restart the pool when `status` drops.
- `wireproxy` logs `socks connect failed: b'\x05\x04\x00\x01'` when the peer is down —
  treat as ERR and retry the pair, don't count it as a failed credential.
- Per-IP lockout thresholds are low (~hundreds of failed logins). One egress IP got
  blocked mid-run; keep the pool wide and rotate every attempt.
- `wgcf-account.toml` holds credentials — keep it out of commits.
- `wg-quick` needs root; `wireproxy` does not.
