# @internal/backstage-plugin-opscryer

Frontend plugin that embeds the [OpsCryer v2](https://github.com/nahallacman/opscryer) cockpit (Port `:8088`) into Backstage as a page at `/opscryer`, reachable from the sidebar.

This plugin lives in the OpsCryer repository and is consumed by Backstage 2.0 portal integrations using `createFrontendPlugin` + `PageBlueprint`, config-driven via `integrations.opscryer[].baseUrl`, with delegated token `postMessage` handshaking (`opscryer:ready`, `opscryer:setDelegatedToken`, `opscryer:delegatedTokenAck`).

## What it does

- Registers an `/opscryer` page in Backstage (`page:opscryer` route ref + `PageBlueprint` extension)
- Renders the OpsCryer v2 zero-build ESM UI inside a responsive iframe card
- Adds a "Launch in new tab" button and a "Read-only integration" chip
- Reads the browser origin from `app-config.yaml` under `integrations.opscryer[].baseUrl`, defaulting to `http://localhost:8088`

## Backstage Embedding & Fail-Closed CSP (`OPSCRYER_ALLOWED_FRAME_ANCESTORS`)

By default, OpsCryer v2 emits:
- `Content-Security-Policy: ...; frame-ancestors 'none'`
- `X-Frame-Options: DENY`

To permit embedding inside Backstage, configure `OPSCRYER_ALLOWED_FRAME_ANCESTORS` with your explicit Backstage origin(s) (never `*`):

```bash
OPSCRYER_ALLOWED_FRAME_ANCESTORS="https://backstage.example.internal" opscryer-server --host 127.0.0.1 --port 8088
```

When one or more valid `http://` or `https://` origins are configured:
- OpsCryer emits `frame-ancestors https://backstage.example.internal` in `Content-Security-Policy`
- OpsCryer omits `X-Frame-Options: DENY` so modern browsers honor `frame-ancestors`
- `GET /api/v1/ui/bootstrap` advertises `allowed_host_origins` to the embedded ESM UI so `host_bridge.js` validates incoming `postMessage` origins strictly against your Backstage host
- Any wildcard (`*`), malformed origin, or unsafe scheme fails closed to `frame-ancestors 'none'` + `X-Frame-Options: DENY` (legacy `OPSCRYER_FRAME_ANCESTORS` is also honored as a fallback)

## Custom Partner UI (`OPSCRYER_UI_DIR`)

Partner teams can mount a custom static UI bundle without rebuilding OpsCryer by setting `OPSCRYER_UI_DIR=/path/to/ui-bundle`. Every served asset is protected by strict path containment (symlink refusal, traversal rejection) and the same fail-closed CSP headers.

## Mounting an External Knowledge Graph

Live, company, group, or personal Knowledge Graph files must **never** be placed inside the OpsCryer tool repository. OpsCryer ships only the generic `src/opscryer/data/sample-graph-data.json` demo fixture.

To visualize an external `SpatialGraphContract v1` JSON file, set `OPSCRYER_GRAPH_FILE`:

```bash
OPSCRYER_GRAPH_FILE=/data/knowledge-graph.json opscryer-server --host 127.0.0.1 --port 8088
```

In containers, mount the external file read-only under `/data`:

```bash
docker run --rm -p 8088:8088 \
  -v /path/to/external/knowledge-graph.json:/data/knowledge-graph.json:ro \
  -e OPSCRYER_GRAPH_FILE=/data/knowledge-graph.json \
  -e OPSCRYER_ALLOWED_FRAME_ANCESTORS=https://backstage.example.internal \
  opscryer:latest
```
