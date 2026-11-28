# Log Radar Intelligence

> From Screen Field to Root Cause. Understand Every Application Failure.

Log Radar Intelligence is a local-first diagnostic analysis tool for application logs, Flexi screen definitions, API activity, and evidence-backed investigation.

## Current capabilities

- Streaming browser-side log parsing with a Web Worker.
- Flexi Runtime detection, screen/code upload, and field-event inspection.
- API, HTTP status, correlation ID, SQL, exception, and timeline extraction.
- Deterministic root-cause rules with visible evidence; no external AI provider is configured.
- Privacy-mode presentation redaction and a loopback-only local server for optional editor integration.

## Run locally

```powershell
node logradar-server.js
```

Open `http://localhost:9090`. No data is sent to an external service by the application itself.

## Architecture

See [architecture/ARCHITECTURE.md](architecture/ARCHITECTURE.md) for the staged migration plan, data entities, correlation provenance, feature boundaries, and security decisions.

## Development checks

```powershell
node --check app.js
node --check core/lri-foundation.js
node tests/foundation.test.js
```

The repository is intentionally independent and has no Git remote configured. Do not add credentials to source control; use `.env` locally and begin from `.env.example` when server-side configuration is introduced.
