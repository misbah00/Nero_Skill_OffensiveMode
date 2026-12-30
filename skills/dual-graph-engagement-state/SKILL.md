---
name: "dual-graph-engagement-state"
description: "Use when an offensive engagement spans multiple targets, assets, hypotheses or workers and you need structured state instead of ad-hoc loot notes. Defines the Asset Graph + Exploration Graph with exploration_edges, exploration_anchors, coverage and cross-worker trace search via the nero-evidence MCP server."
tags: ["graph","dual-graph","assets","exploration","coverage","anchors","mcp","state","evidence"]
---

# Dual-Graph Engagement State

Pisahkan **apa targetnya** dari **apa yang sudah dicoba**:
- **Asset Graph (global, lintas task):** `companies`, `company_scope`, `assets` — hierarki deterministik `root_domain → subdomain → ip → service → app → endpoint`, dedup otomatis via `assetDedupKey(company, kind, value, parent)`.
- **Exploration Graph (per task):** `explorations`, `exploration_nodes` (`goal | intent | fact | finding | hint`), `exploration_edges` (`spawns | derived_from | yields | proves | blocks`), `activity` (step-level trace).
- **Anchors:** `exploration_anchors(node_id, asset_id)` menghubungkan keduanya → lookup maju (aset yang diserang sebuah intent) dan mundur (semua intent/fact/finding yang menyentuh sebuah aset = *Asset Coverage*).

DB: `~/.nero/graph.sqlite` (override `NERO_GRAPH_DB`), SQLite via `node:sqlite`, tanpa server tambahan.
Pasangan wajib: `offensive-evidence-ledger`.

## Alur kerja (MCP `nero-evidence`)

### 1. Inisialisasi target
```text
evidence_layout(target="example.com", company="example.com")
→ asset root_domain + exploration_id
```
Bangun hierarki aset saat recon menemukan host baru:
```text
graph_asset_add(company="example.com", kind="subdomain", value="api.example.com", parentId=<root>)
graph_asset_add(company="example.com", kind="endpoint", value="api.example.com/api/users", parentId=<sub>, scope="in")
```

### 2. Goal → intent → fact → finding (closed loop)
```text
goal    = graph_node_add(explorationId, kind="goal", title="...")
intent  = graph_node_add(explorationId, kind="intent", title="Uji CORS /api", assetIds=[endpoint])
fact    = graph_node_add(explorationId, kind="fact", title="ACAO *", evidenceIds=[ev_1], assetIds=[endpoint])
finding = graph_node_add(explorationId, kind="finding", title="Wildcard CORS", severity="LOW",
                         verdict="positif", evidenceIds=[ev_1,ev_2], assetIds=[endpoint])

graph_edge_add(explorationId, goal, intent, "spawns")
graph_edge_add(explorationId, intent, fact, "yields")
graph_edge_add(explorationId, fact, finding, "proves")
```
`evidence_capture` otomatis membuat node `fact`, anchor ke endpoint, dan `activity`;
`evidence_finding` otomatis membuat node `finding` + anchor. Gunakan `graph_anchor_add`
bila menghubungkan node yang sudah ada ke aset tambahan.

### 3. Coverage & trace exchange
```text
graph_coverage(explorationId)            → aset mana yang belum disentuh
graph_nodes_for_asset(assetId)           → semua intent/fact/finding pada aset itu
graph_assets_for_node(nodeId)            → aset yang jadi sasaran sebuah intent
graph_activity_add(explorationId, nodeId, worker="A", tool="bash", action="...", detail="...")
graph_search_traces(explorationId, query="token", excludeNodeId=<own intent>)
graph_overview(explorationId)            → nodes + edges + anchors + assets + coverage
```
`graph_search_traces` memungkinkan worker membaca petunjuk dari step worker lain
tanpa keluar dari scope intent-nya sendiri (own intent dikecualikan).

### 4. Tutup engagement
- Setiap finding di `findings/F-NN-*.md` harus punya `evidence_id` + `sha256` yang cocok dengan `raw/ev_*.json` (`evidence_verify`).
- Status node `done` / `negative` untuk yang sudah dibuktikan; `open` / `blocked` untuk yang belum → tulis `belum diuji`, jangan "aman".
- `graph_coverage` dipakai untuk mengisi baris **belum diuji** di `REPORT.md` / `UNTESTED.md`.

## Pitfalls

- Jangan membuat aset dengan parent yang levelnya sama atau lebih tinggi (`addAsset` menolak; urutan: `root_domain < subdomain < ip < service < app < endpoint`).
- `addEdge` menolak endpoint dari exploration berbeda; satu graf per task.
- Anchor dan edge bersifat idempotent (UNIQUE), aman dipanggil ulang.
- `evidence_capture` membuat `fact` baru setiap kali — gunakan `nodeId` bila ingin menganchor ke node yang sudah ada, atau `graph_node_update` untuk mengubah status.
- Dual-graph menyimpan **state**, bukan bukti: bukti tetap file `raw/ev_*.json` + SHA-256 di `loot/<target>/`.
