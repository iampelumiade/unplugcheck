# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Contributors are credited by name or handle.

## [Unreleased] – 0.1.0

### Added (milestone 1)
- Dependency ledger with evidence grades, controller and jurisdiction per row.
- Collectors: AI runtimes and their telemetry and cloud switches (Ollama, vLLM, llama.cpp,
  LM Studio, Open WebUI), external AI endpoints, update channels (apt, dnf, pip, Docker and
  containers registries, Ollama registries, Hugging Face), and model inventory (GGUF and
  safetensors headers, licence and origin hints, SHA-256).
- Rubric v0 (draft) with breakers UC-B01 to UC-B07 and weakest-link levels L0–L4.
- Seed jurisdiction dataset (41 organisations, CC-BY-4.0, every fact sourced).
- JSON and Markdown reports with a deterministic report hash; JSON Schema.
- `unplugcheck scan` and `unplugcheck rubric`.

### Planned before 0.1.0
- Hardware collector: GPU driver and firmware, fwupd HSI, licence daemons (assesses UC-B06).
- Importers: Dave, iscooked, egress-monitor logs, CycloneDX ML-BOM.
- HTML, SARIF and CycloneDX output; baseline diff; MCP client configuration; container image inventory.

### Planned for 0.2.0
- Disconnect drill (assesses UC-B07 and enables L4).
