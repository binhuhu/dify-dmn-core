# Privacy Policy — `brianhu/dmn_core` 1.0.0

- **No External Network Calls**: `brianhu/dmn_core` evaluates all DMN policies purely inside the local Dify plugin runtime without making outbound HTTP requests or connecting to external databases.
- **Native Dify Storage Only**: Policy bundles, immutable content-addressed objects, release pointers, and per-author drafts are stored exclusively inside the workspace's own Dify `session.storage`.
- **No Telemetry or Third-Party Sharing**: No input payloads, rule definitions, or evaluation traces are sent outside the hosting Dify / AgentHub environment.
