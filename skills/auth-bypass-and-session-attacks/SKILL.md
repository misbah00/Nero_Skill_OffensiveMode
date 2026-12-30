---
name: "auth-bypass-and-session-attacks"
description: "Use when testing login, session, JWT, CORS, CSRF, IDOR, and role/access-control boundaries on an in-scope application. Produces verdict-backed proof of authentication or authorization failure using captured exchanges."
tags: ["authentication","authorization","jwt","csrf","idor","session","cors","hydra","ffuf","evidence"]
---

# Auth Bypass and Session Attacks

## When to use

- Menguji apakah endpoint benar-benar memerlukan login, apakah token bisa dimanipulasi, atau apakah pengguna biasa bisa mengakses resource pengguna lain / fungsi admin.
- Membuktikan CSRF/CORS dengan dua origin berbeda + OPTIONS preflight, bukan satu header saja.
- Menguji kekuatan kredensial login dengan `hydra` secara terukur.

**Pasangan wajib:** `offensive-evidence-ledger` (bukti `raw/ev_*.json`) dan `active-web-exploitation-and-proof` bila masuk ke injeksi.

## Prasyarat

- `curl`, `hydra`, `ffuf`, `jq`, `python3`, Node >= 22 (`scripts/evidence/cli.mjs`), browser tool untuk alur login berbasis JS.
- Daftar endpoint + method + peran pengguna (anon, user A, user B, admin) yang diuji.
- **Simpan state awal ke `loot/<target>/orig/`** sebelum mengirim POST yang menulis data (mis. ubah password, kirim email).

## Langkah

### 1. Peta matriks akses
Buat tabel `endpoint × method × peran` dari kode/JS bundle/route yang ditemukan; tandai yang belum teruji sebagai `belum diuji`.

### 2. Auth & role bypass
```bash
EV="node scripts/evidence/cli.mjs"
# Tanpa token, dengan token user A, dengan token user B, dengan token admin
$EV capture --url 'https://<target>/api/admin/users' --target <target> --note 'anon'
$EV capture --url 'https://<target>/api/admin/users' --target <target> \
  --header 'Authorization: Bearer <userA_token>' --note 'userA'
```
Bandingkan status + body + `sha256`. Akses berhasil pada peran yang tidak semestinya → `positif` (broken access control). 401/403 konsisten → `negatif` untuk endpoint itu.

### 3. IDOR / horizontal privilege escalation
- Ambil dua akun uji (A dan B). Ganti identifier resource (`id`, `uuid`, `doc`) milik B pada request A.
- Jika respons mengembalikan data B → `positif`; simpan dua `ev_*.json` (sebelum/sesudah penggantian).
- Jangan mengekstrak data sensitif yang tidak perlu untuk membuktikan kerentanan — cukup marker unik/metadata.

### 4. JWT & session
- Decode header/payload dengan `python3 -c "import base64,json;..."` (tanpa mengubah token asli di laporan).
- Uji `alg: none`, algoritma mismatch (RS→HS), `kid` manipulation, `exp` tidak divalidasi, dan logout/revoke yang tidak benar-benar membatalkan token.
- Setiap uji direkam dengan `$EV capture`; token mentah otomatis `[REDACTED]`.

### 5. CSRF & CORS — bukti lengkap
```bash
# Dua origin berbeda + preflight (lihat juga aturan Nero: jangan klaim sebelum lengkap)
$EV capture --url 'https://<target>/api/state' --target <target> \
  --header 'Origin: https://evil.example' --note 'CSRF/CORS origin 1'
$EV capture --url 'https://<target>/api/state' --target <target> \
  --header 'Origin: https://attacker.test' --note 'CSRF/CORS origin 2'
$EV capture --url 'https://<target>/api/state' --target <target> \
  --method OPTIONS --header 'Origin: https://evil.example' \
  --header 'Access-Control-Request-Method: POST' \
  --header 'Access-Control-Request-Headers: authorization,content-type' \
  --note 'CORS preflight'
```
- Wildcard ACAO + `Access-Control-Allow-Credentials: true` → berbahaya; wildcard tanpa credentials → biasanya LOW (API Gateway default).
- CSRF: buktikan POST/form yang mengubah state benar-benar diproses tanpa token/anti-CSRF, dengan cookie browser terlampir; kalau POST menulis data, simpan `orig/` + `CHANGES.md` dulu.
- CORS hanya bisa disebut bypass/finding setelah **dua origin + OPTIONS** terverifikasi (aturan Nero).

### 6. Credential stuffing / brute force terukur
```bash
hydra -L wordlists/cpanel-users.txt -P wordlists/cpanel-pass.txt \
  -t 8 -W 2 -f <target> http-post-form '/login:user=^USER^&pass=^PASS^:F=invalid'
```
- Simpan log ke `loot/<target>/raw/hydra_<date>.log`, catat jumlah request + locking yang muncul.
- `-t` moderat saat awal; naikkan agresivitas bila tidak ada rate limit dan scope mengizinkan.
- Deteksi IP block: bandingkan dengan egress kedua sebelum menyimpulkan "kredensial tidak ada" (lihat skill `warp-socks5-pool-for-per-ip-block-bypass`).

### 7. Tutup finding
```bash
$EV finding --target <target> --title 'IDOR pada /api/doc/{id}' --severity HIGH \
  --evidence ev_anon,ev_userA --summary 'User A membaca resource milik User B'
$EV verify --target <target>
```

## Pitfalls

- Jangan melaporkan "auth bypass" dari satu respons 200 pada endpoint yang memang publik.
- `Authorization` dan `Cookie` otomatis `[REDACTED]` di `ev_*.json`; jangan tempel token asli ke `REPORT.md`.
- Rate limit / IP block bisa memalsukan `negatif` — catat sebagai `belum diuji` bila belum dikonfirmasi dari egress lain.
- Untuk POST yang mengirim email atau mengubah data, minta kejelasan scope di `CHANGES.md` dan simpan kondisi awal dulu.
