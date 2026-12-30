---
name: "offensive-evidence-ledger"
description: "Use for any offensive or recon engagement in Nero where findings must be backed by reproducible HTTP evidence. Defines the standard loot/<target>/ layout, capture/CLI/MCP workflow, SHA-256 integrity verification, and CHANGES.md rollback rule."
---

# Offensive Evidence Ledger

Setiap klaim temuan harus menunjuk ke file bukti yang bisa dibuktikan ulang.
Jangan pernah menulis finding hanya dari potongan stdout yang terpotong.

## Prasyarat

- Node >= 22 (di host: Node 26, tanpa dependency tambahan).
- Workspace Nero, skrip di `scripts/evidence/`.
- Opsional: MCP server `nero-evidence` terdaftar di `~/.nero/config.json` → `mcp.servers`.

## Skema baku `loot/<target>/`

```
loot/<target>/
  manifest.json         schema nero.loot.v1: scope, evidence[], findings[], updated_at
  raw/                   ev_<ts>_<rand>.json (HAR-like, redacted, sha256) + artifact lain
  findings/              F-NN-<slug>.md, satu temuan satu file
  evidence/              snapshot pendukung (opsional)
  orig/                  salinan asli config/hash/struktur DB SEBELUM mengubah
  CHANGES.md             satu baris perubahan + kolom "cara balik" konkret
  REPORT.md              ringkasan + tabel verdict
  UNTESTED.md            area yang belum diuji (jangan label aman)
```

`<target>` = hostname/domain tanpa skema dan path (contoh `example.com`, `example.co.id`).

## Format record bukti (`raw/ev_*.json`)

```json
{
  "schema": "nero.evidence.v1",
  "id": "ev_...",
  "timestamp": "ISO-8601",
  "target": "...",
  "method": "GET",
  "url": "...",
  "status": 200,
  "hops": [{ "hop": 1, "request": {...}, "response": {...}, "duration_ms": 0 }],
  "raw_sha256": "<sha256 body respons mentah>",
  "redacted": true,
  "capture_options": {...}
}
```

Redaction otomatis: `Authorization`, `Cookie`, `Set-Cookie`, `x-api-key`, Bearer,
JWT, AWS key, private key, dan pola `password=...` / `api_key=...` di body.
Header/body sensitif ditulis `[REDACTED]` atau `[REDACTED JWT]`.

## Alur kerja

### 1. Inisialisasi
```bash
node scripts/evidence/cli.mjs layout --target <target>
```

### 2. Capture exchange (CLI atau MCP `evidence_capture`)
```bash
# GET sederhana
node scripts/evidence/cli.mjs capture --url https://<target>/ --target <target> \
  --note 'baseline GET /'

# Dengan header / origin berbeda + OPTIONS preflight
node scripts/evidence/cli.mjs capture --url https://<target>/api --target <target> \
  --header 'Origin: https://evil.example' --method OPTIONS \
  --note 'CORS preflight origin 1'

# Lewat proxy perekam (HTTP dicatat penuh, HTTPS CONNECT di-tunnel)
node scripts/evidence/proxy.mjs --target <target> --addr 127.0.0.1:8788
HTTPS_PROXY=http://127.0.0.1:8788 HTTP_PROXY=http://127.0.0.1:8788 curl -s http://<target>/
```

MCP tools yang tersedia bila server terdaftar: `evidence_layout`, `evidence_capture`,
`evidence_finding`, `evidence_link`, `evidence_verify`, `evidence_manifest`.

### 3. Buat finding yang merujuk evidence id
```bash
node scripts/evidence/cli.mjs finding --target <target> \
  --title 'Wildcard CORS pada /api' --severity LOW --verdict positif \
  --evidence ev_xxx,ev_yyy --summary 'ACAO * pada dua origin + OPTIONS'
```

Atau lampirkan ke finding yang sudah ada:
```bash
node scripts/evidence/cli.mjs link --target <target> \
  --finding findings/F-01-wildcard-cors.md --evidence ev_zzz
```

### 4. Verifikasi integritas sebelum laporan
```bash
node scripts/evidence/cli.mjs verify --target <target>
```
Periksa `ok: true`, `broken_refs: []`, dan `sha256` cocok. Jika `ok: false`,
jangan kirim laporan — perbaiki referensi atau capture ulang.

## Aturan temuan

- Satu temuan satu file `findings/F-NN-<slug>.md`.
- Sertakan `Severity`, `Status`, `Verdict` (`positif | negatif | belum diuji`), dan daftar `Evidence` berisi path + `id` + `sha256`.
- Temuan negatif juga butuh bukti (mis. header tidak ada, status 403), bukan sekadar "tidak ditemukan".
- Area yang belum diuji masuk `UNTESTED.md` dan tabel verdict — **jangan** ditulis "aman".
- Sebelum mengubah state target: simpan asli ke `orig/`. Sesudah mengubah: satu baris di `CHANGES.md` dengan kolom "cara balik" konkret.
- Jangan menyalin kredensial/token mentah ke laporan; gunakan id bukti + sha256.

## Batasan proxy

Proxy lokal ini **bukan MITM**: HTTP dicatat request+response penuh; HTTPS `CONNECT` hanya
mencatat keputusan tunnel (TLS lewat tanpa dekripsi, `raw_sha256: null`). Untuk HTTPS
penuh, jalankan capture eksplisit (`evidence_capture`) atau pasang MITM/CA yang
terisolasi dan tetap simpan ke format `nero.evidence.v1`.

## Verifikasi

```bash
node scripts/evidence/cli.mjs verify --target <target>
```
