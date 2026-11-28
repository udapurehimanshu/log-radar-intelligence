# Log Radar Intelligence architecture

## Current platform and migration approach

The application is a dependency-free browser client with an optional loopback-only Node server. Existing parsing and dashboard behavior remain in `app.js` and `log-worker.js` while new work is added behind stable domain interfaces. This is an incremental migration, not a rewrite.

## Target layers

| Layer | Responsibility | Current entry point |
| --- | --- | --- |
| Presentation | Views, navigation, theme, accessibility, rendering | `index.html`, `index.css`, future `features/` |
| Application | Shared state, filters, cross-module navigation | `core/lri-foundation.js`, existing `STATE` |
| Domain | Stable records, relationship provenance, evidence | `core/lri-foundation.js` |
| Processing | Parsing, normalization, extraction, correlation | `app.js`, `log-worker.js`, future `processing/` |
| Reasoning | Deterministic rules now; provider-backed AI only by explicit configuration | `logradar-brain.js`, future `features/investigation/` |
| Local integration | Static serving and local editor bridge | `logradar-server.js` |

## Canonical entities

`AnalysisSession`, `Screen`, `Field`, `LifecycleEvent`, `ApiCall`, `LoggerEvent`, `StatusMessage`, `CodeReference`, `Incident`, and `Evidence` use stable IDs. Every relationship records provenance as `direct_identifier`, `explicit_source`, `structural`, or `inferred_temporal`.

No inferred relationship is presented as a confirmed fact. Records retain source line indexes and source IDs wherever the input supplies them.

## Feature boundaries

- `core/`: dependency-free domain, state, filtering and correlation contracts.
- `processing/`: parsers, normalizers and extractors; new formats register here.
- `features/dashboard/`: operational metrics and drill-down navigation.
- `features/screens/`: Screen Explorer and Field Intelligence.
- `features/api/`: API Explorer and request/response views.
- `features/investigation/`: evidence packaging and validated AI responses.
- `tests/`: synthetic fixtures and browser-independent unit tests.

The directories are introduced incrementally; no legacy behavior is moved until a test protects it.

## Security boundaries

Uploaded diagnostics are untrusted. UI rendering must escape text. Privacy redaction occurs before presentation and before any future external AI request. AI providers are disabled until explicitly configured through a server-side integration; browser code must never embed credentials.

## Architectural decisions

1. Keep parsing deterministic and local by default.
2. Preserve the streaming worker for large files.
3. Use the new session model as an adapter over current parser output before replacing legacy structures.
4. Treat source mapping as unavailable unless a real file/line reference or explicit screen-code relationship exists.
5. Keep the optional local server loopback-only; hardening its editor endpoint is a later security task.
