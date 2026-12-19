# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Contributors are credited by name or handle.

## [Unreleased]

### Added
- Disconnect drill: `unplugcheck drill` starts the stack in a sandbox with no network and runs its
  own smoke test (list models, one completion, optionally one embedding, and an operator `--smoke`
  command) for Ollama, llama.cpp, vLLM, LM Studio, Open WebUI and OpenAI-compatible servers.
  - Backends: unprivileged Linux namespaces (`unshare`, default) and Docker (`--network none`
    probe container with the stack joined to it; nothing is pulled). Nothing on the host is changed.
  - A logging resolver inside the sandbox records every name the stack asks for while offline.
  - Optional control run with the network allowed (`--control`) to show whether a failure is
    caused by the network.
  - Drill reports (`unplugcheck-drill.json`, `drill.schema.json` 0.1) carry their own report hash,
    the runtime version or image id, and a `lab`, `smoke-test` or `other` context.
- `unplugcheck scan --drill FILE`: failures become `observed` egress rows that trigger UC-B07;
  names asked for that contradict a configured "off" switch flip that row on. L4 is now reachable
  when every runtime found passed a drill.
- Markdown and HTML reports have a "Disconnect drill" section.
- Release workflow that builds the sdist and wheel and publishes to PyPI with Trusted Publishing
  (no stored token), on a published GitHub release or by hand.
- In-house security scan workflow (`.github/workflows/security-scan.yml`) and the record of the
  13 December 2026 scan (`docs/security/in-house-scan-2026-12-13.md`).

### Fixed
- Apt source URIs copied into evidence no longer keep embedded credentials, queries or fragments.
- File reads used by the scan skip fifos, sockets and device nodes, so a non-regular file in a
  model cache or config path cannot stall the process. Imported JSON is read only up to the
  existing 64 MB importer cap.

### Changed
- Report schema 0.3: `summary.drill` added; UC-B07 is assessed when a drill report is given.
- Rubric v0 (still a draft): L4 and UC-B07 wording updated for the drill; `max_level_with_drill`.
- GitHub Actions in the CI, release and security-scan workflows are pinned to commit SHAs.
  Checkout no longer leaves a job token in `.git`.
- README: one-line summary and pipx install instructions (PyPI release coming).

## [0.1.0] – 2026-11-30

First public pre-alpha release. The rubric (v0) is a draft for public comment.

### Added
- Dependency ledger with evidence grades, controller and jurisdiction per row.
- Collectors: AI runtimes and their telemetry and cloud switches (Ollama, vLLM, llama.cpp,
  LM Studio, Open WebUI), external AI endpoints, update channels (apt, dnf, pip, Docker and
  containers registries, Ollama registries, Hugging Face), and model inventory (GGUF and
  safetensors headers, licence and origin hints, SHA-256).
- Rubric v0 (draft) with breakers UC-B01 to UC-B07 and weakest-link levels L0–L4.
- Seed jurisdiction dataset (CC-BY-4.0, every fact sourced).
- JSON and Markdown reports with a deterministic report hash; JSON Schema.
- `unplugcheck scan` and `unplugcheck rubric`.

### Added (later in the 0.1.0 cycle)
- Hardware collector: GPUs (PCI), NVIDIA, AMD and Intel kernel drivers, video BIOS and GSP firmware,
  CUDA and ROCm versions, the NVIDIA licensing client (`nvidia-gridd`), the last fwupd HSI score
  (database opened read-only) and fwupd/LVFS firmware remotes. Breaker UC-B06 is now assessed.
- MCP client configurations: Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Copilot CLI,
  Gemini CLI, Zed and Codex. Remote servers trigger UC-B02. `npx`, `uvx` and `docker run` servers are
  recorded as fetch-at-start update channels, and a custom npm registry in `~/.npmrc` is respected.
- Container inventory from Docker's state files, or from `docker ps` on the local socket only
  (`--no-docker` turns it off). Container environments feed the runtime switch checks.
- Open WebUI: a row for the bundled Chroma (PostHog) telemetry, recorded as off with sources, and
  OpenTelemetry export rows when the operator switches it on.
- Importers: Dave JSON and SARIF, any SARIF 2.1.0 log, iscooked JSON (schema 1), llm-egress-watch
  JSONL, and CycloneDX 1.4–1.6 (ML-BOM). Egress that contradicts a configured "off" flips that row on.
- Exporters: self-contained HTML, SARIF 2.1.0 (validated against the OASIS schema) and CycloneDX 1.6
  (validated against the official schema). `--out` writes all formats.
- Baseline diff: `--baseline`, `--fail-on-regression` (exit 4) and `unplugcheck diff`.
- Jurisdiction dataset 0.2: added dl.google.com, registry.npmjs.org (GitHub), licensing.nvidia.com,
  and a new LVFS record (42 organisations, every fact sourced).

### Changed
- Rubric v0 (still a draft): UC-B02 now also covers remote MCP servers, UC-B04 ignores models that
  appear only in an imported BOM, and UC-B06 is assessed from 0.1.
- Report schema 0.2 adds `containers`, `imports` and an optional `baseline_diff`.
- Ledger rows merged by id now combine list attributes (for example, all images from one registry).

### Not yet done
- Publishing to PyPI and a container registry (install from the repository for now).

### Planned for 0.2.0
- Disconnect drill (assesses UC-B07 and enables L4).
