# Integrations: importers and exporters

unplugcheck answers one question: what does a self-hosted AI stack still depend on, who controls it
and under which jurisdiction? Other good tools answer neighbouring questions. Rather than compete,
unplugcheck reads their output and writes formats their users already have dashboards for.

Each importer was written from the project's public documentation and output format. No code was
copied from any of them. Every imported file is recorded in the report with its file name and
SHA-256, so a reader can tell exactly what was brought in.

## Importers (`--import [KIND:]FILE`)

The kind is detected from the content when the `KIND:` prefix is left out.

### Dave (`dave`, `sarif`)

- Project: https://github.com/dave-sec/dave (AGPL-3.0). Security audit for self-hosted AI stacks.
- Formats read: `dave scan --format json` (`{"tool": "dave", "version", "score", "grade", "findings": [...]}`,
  each finding with `rule_id`, `severity`, `title`, `source`, optional `service` and `line`) and
  `--format sarif` (SARIF 2.1.0).
- What is kept: rule id, severity, title and location. The `evidence` and `detail` fields are not
  imported, because they can contain the secret a finding is about.
- Effect: a separate "Imported: dave" section. Dave's own grade is quoted as Dave's. The unplugcheck
  level does not change.

### Any SARIF 2.1.0 log (`sarif`)

- `runs[].tool.driver` (name, version, rules) and `runs[].results[]` (`ruleId`, `level` or the rule's
  `defaultConfiguration.level`, `message.text`, first physical location).
- Levels map to severities: error → high, warning → medium, note → low, none → info.

### iscooked (`iscooked`)

- Project: https://github.com/johnpippett/iscooked (MIT). AI and coding-agent security scanner.
- Format read: `iscooked --json` with `schema_version: 1`. As its documentation requires, only reports
  with `completed: true` are accepted.
- What is kept: problem states only (`critical`, `warning`, `unknown`), with the check id, title and
  message. Its heuristic score is quoted as iscooked's (a higher score means more exposed).
- Effect: a separate section. The unplugcheck level does not change.

### llm-egress-watch (`egress`)

- Project: https://github.com/7hemas7er/llm-egress-watch. Records outbound connections made by
  local LLM engines and agents.
- Format read: the daily JSONL logs (`/var/log/llm-egress-watch/YYYY-MM-DD.jsonl`), one object per
  connection with `t`, `proto`, `ip`, `port` and, when known, `name` (from DNS), `container`, `image`,
  `unit`, `process`, `comm` and `skipped`. Pass a file or the whole directory.
- Effect: one `egress` row per (process or container, destination), graded `observed`, with
  connection counts, ports and first and last times. Private destinations are skipped.
- Cross-check: when a destination matches the target of another ledger row, the observation is added
  to that row. If the row said the feature was off, it is set to `enabled` and tagged
  `contradicted-by-egress`, so the relevant breaker applies.

### CycloneDX (`cyclonedx`)

- Standard: https://cyclonedx.org/capabilities/mlbom/ (JSON, spec 1.4–1.6). Produced, for example,
  by Cisco AI BOM and other AI-BOM tools.
- `machine-learning-model` components: licence, supplier or publisher, SHA-256 and a
  `pkg:huggingface/<namespace>/<name>` package URL are read as `declared` evidence.
  - A declared SHA-256 that equals a digest unplugcheck computed on the host attaches the claim to
    that model row. It fills in a missing licence or origin, but the claim stays graded `declared`.
  - Other models are added as rows tagged `not-found-on-host`. They are shown, but do not count
    towards breakers, because they are not stored on the host.
- `services` with endpoints become declared `cloud_api` rows.

## Exporters (`--out DIR` or `--format`)

| Format | Notes |
|---|---|
| HTML | One file with inline CSS, no JavaScript, no external fonts or images, and a Content-Security-Policy of `default-src 'none'`. Every value is escaped. |
| SARIF 2.1.0 | Rules are the rubric's breakers. A cap at L0 or L1 maps to `error` and L2 to `warning`. Host paths become physical locations under the `HOSTROOT` base (`file:///`), and everything else becomes a logical location named after the ledger row. `partialFingerprints` keep results stable between scans. Tested against the OASIS schema. |
| CycloneDX 1.6 | Models are `machine-learning-model` components with computed SHA-256 and a Hugging Face purl. GPUs, drivers, firmware and toolkits become `device`, `device-driver`, `firmware` and `platform` components; runtimes are `application` and containers `container`. Telemetry, APIs, update channels and egress become `services` with a provider and `x-trust-boundary`. All unplugcheck facts are recorded as `unplugcheck:*` properties. The serial number is derived from the report hash. Tested against the official 1.6 schema. |

Licence strings found on hosts are not always SPDX identifiers, so CycloneDX output uses
`license.name` rather than `license.id`.
