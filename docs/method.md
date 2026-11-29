# Method

This page explains how unplugcheck reaches its result. The rubric it applies is
**the unplugcheck project's own method**, published as versioned YAML in
[`src/unplugcheck/rubric/v0.yaml`](../src/unplugcheck/rubric/v0.yaml). It is not a standard,
not a certification and not the European Commission's SEAL scale.

## 1. The dependency ledger

Each residual dependency found becomes one ledger row:

| Field | Meaning |
|---|---|
| `id` | stable identifier, `area:component:target` |
| `area` | `telemetry`, `cloud_api`, `update_channel`, `model`, `hardware`, `egress` |
| `component` | the runtime or subsystem (for example `ollama`, `apt`) |
| `target` | the host, registry or model the dependency points to |
| `status` | `enabled`, `disabled`, `present` or `unknown` |
| `requirement` | `runtime_required`, `runtime_optional`, `update_time` or `unknown` |
| `evidence` | list of `{grade, source, detail}` |
| `evidence_grade` | the strongest grade among the evidence |
| `controller` | the organisation that controls the target, with its parent chain |
| `jurisdiction` | the controller's country and the basis for it, from the dataset |
| `breakers` | rubric breakers this row triggers |
| `tags`, `attributes` | extra facts (for example `internal-mirror`, file digests) |

The ledger's JSON Schema is in [`src/unplugcheck/schema/report.schema.json`](../src/unplugcheck/schema/report.schema.json).

## 2. Evidence grades

From strongest to weakest:

1. **observed**: seen directly on the host (a file, a running process's environment, a model's bytes).
2. **configured**: read from configuration that will apply (a systemd unit, a Compose file, a repository list).
3. **vendor_documented**: the vendor's documentation or source code says this is the default behaviour.
4. **declared**: stated by a person or an imported tool, not checked by unplugcheck. For example,
   claims in an imported CycloneDX BOM.
5. **unknown**: could not be determined.

A default-on feature with no switch found is `enabled` on `vendor_documented` evidence.
If the place where a switch would be set cannot be read (for example another user's process
environment), the status is `unknown`. **Unknown never counts as off.**

Connections recorded by an egress monitor (llm-egress-watch) are graded **observed**. They are real
traffic seen on the host, even though another tool recorded it. When such an observation contradicts
a configured "off", the observation wins: the row becomes `enabled` and is tagged
`contradicted-by-egress`. Findings imported from hardening scanners are reported separately and never
change the level ([integrations.md](integrations.md)).

## 3. Controller and jurisdiction

The target host or model namespace is matched against the seed dataset
([docs/jurisdiction-data.md](jurisdiction-data.md)): longest domain suffix first, then Hugging
Face namespaces. Models are attributed first to their stated origin (for example a GGUF
`general.base_model` repository) and otherwise to their publishing namespace. Hardware rows (GPUs, drivers, firmware, toolkits and licensing clients) are attributed to the vendor
named by the PCI vendor id or the driver. Loopback, private and internal names resolve to the
operator (`local`). Anything not in the dataset stays
unknown; the tool does not guess.

## 4. Breakers and the weakest-link level

Each breaker caps the overall level when triggered. The level is the lowest cap reached,
starting from L3 (L4 needs the disconnect drill, which arrives in v0.2).

| Breaker | Name | Cap | Assessed |
|---|---|---|---|
| UC-B01 | no-local-model | L0 | v0.1 |
| UC-B02 | external-ai-endpoint (AI API or remote MCP server) | L1 | v0.1 |
| UC-B03 | vendor-outbound-on | L1 | v0.1 |
| UC-B04 | model-record-incomplete (licence, origin or digest) | L2 | v0.1 |
| UC-B05 | external-update-channel | L2 | v0.1 |
| UC-B06 | online-licence-validation | L2 | v0.1 |
| UC-B07 | runtime-internet-required | L1 | v0.2 (disconnect drill) |

| Level | Name |
|---|---|
| L0 | Externally dependent |
| L1 | Local inference, live external ties |
| L2 | Local inference, quiet by configuration |
| L3 | Local inference, mirrored and recorded |
| L4 | Disconnect-tested (v0.2) |

Notes on specific breakers:

- **UC-B02** also covers remote MCP servers configured in AI clients. A remote tool server is a
  live external dependency of the AI stack, just as an external model API is.
- **UC-B04** counts only models stored on the host. Models that appear only in an imported BOM do not count.
- **UC-B06** triggers when a licensing client, currently the NVIDIA License System client
  `nvidia-gridd`, is configured and its licence server is not shown to be on the operator's network.
  NVIDIA documents two server types: a Cloud License Service hosted by NVIDIA, and an on-premises
  Delegated License Service. Which one a client uses is set in its configuration token. unplugcheck
  never reads that token, so this case counts as external. A legacy `ServerAddress` that points to a
  local address clears the breaker.

If no AI runtime or model is found, the level is `n/a`. MCP client configurations alone do not make
the level applicable. Breakers that cannot yet be assessed
are listed in every report under "not assessed", so a reader can see what the level does
not cover.

**Credit.** The weakest-link idea, where one failing criterion caps the whole result, is
borrowed from the European Commission's
[Cloud Sovereignty Framework v1.2.1](https://commission.europa.eu/document/download/09579818-64a6-4dd5-9577-446ab6219113_en)
(October 2025). The levels, breakers and their thresholds are this project's own and are not
endorsed by the Commission.

## 5. Reports, the report hash and baselines

Reports have a `body` (everything that describes the findings) and a `meta` part (scan time,
host name, duration). The **report hash** is the SHA-256 of the body serialised as canonical
JSON (sorted keys, compact separators, UTF-8). Two scans of an unchanged host give the same
hash; any change in the findings changes it. The hash shows a report has not been edited since
it was produced; it is not a signature and does not prove who produced it.

Imported files are part of the body (file name, SHA-256 and the imported content), so importing a
different file changes the hash.

A **baseline diff** (`--baseline`, `unplugcheck diff`) compares two reports row by row. It covers
status, requirement, evidence grade, breakers, jurisdiction and model digests. It is stored next to
`meta`, outside the hash. A regression is a lower level, a newly triggered breaker, or a row that
was `disabled` and is now `enabled` or `unknown`.

## 6. Why PyYAML

The rubric and dataset are meant to be read and challenged by people, so they are YAML.
PyYAML is the only runtime dependency; everything else uses the standard library.
