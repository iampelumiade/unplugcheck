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
starting from L3. L4 needs a passing disconnect drill for every AI runtime the scan found (section 7).

| Breaker | Name | Cap | Assessed |
|---|---|---|---|
| UC-B01 | no-local-model | L0 | v0.1 |
| UC-B02 | external-ai-endpoint (AI API or remote MCP server) | L1 | v0.1 |
| UC-B03 | vendor-outbound-on | L1 | v0.1 |
| UC-B04 | model-record-incomplete (licence, origin or digest) | L2 | v0.1 |
| UC-B05 | external-update-channel | L2 | v0.1 |
| UC-B06 | online-licence-validation | L2 | v0.1 |
| UC-B07 | runtime-internet-required | L1 | v0.2, with `scan --drill` (section 7) |

| Level | Name |
|---|---|
| L0 | Externally dependent |
| L1 | Local inference, live external ties |
| L2 | Local inference, quiet by configuration |
| L3 | Local inference, mirrored and recorded |
| L4 | Disconnect-tested (needs `scan --drill`) |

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

## 7. The disconnect drill (v0.2)

The scan reads configuration. The drill is the one part of unplugcheck that **runs something**:
your own stack, started by you, inside a sandbox with no network. It answers one question: does
the stack's own smoke test still work when the Internet is gone, and if not, what did it reach for?

### What it runs

1. **Sandbox.** The stack gets a network namespace whose only interface is loopback (`lo`),
   with no route out. Before anything starts, the drill checks this: it lists the interfaces and
   asks the kernel for a route to a documentation address (a UDP `connect()`, which sends no
   packet). If a route exists, the drill stops and reports that instead of running.
2. **Logging resolver.** Inside the sandbox only, `/etc/resolv.conf` points at a small resolver
   on 127.0.0.1 that records each name asked for and answers SERVFAIL, which is what an
   application sees when DNS is unreachable. Unix sockets of `systemd-resolved` and `nscd` are
   hidden inside the sandbox so that lookups cannot bypass it.
3. **Start.** The stack is started with your command (`--start`) or from your image (`--image`),
   and the drill waits for its API to answer (`start` probe).
4. **Probes,** against the API on loopback, for Ollama, llama.cpp, vLLM, LM Studio, Open WebUI or
   any OpenAI-compatible server: `list_models`, one short `completion`, optionally one `embedding`,
   and your own `--smoke` command (exit status 0 means pass). Response bodies and prompts are not
   kept.
5. **Output.** The stack's own output is scanned for lines that look like network errors; up to 20
   such lines are kept after redaction (query strings, `key=` and `token=` values and long
   token-like strings are removed). Paths are reduced to file names.
6. **Optional control run** (`--control`). The same start command and probes run once more with
   the network allowed. This is the only way to show that a failure is *caused* by the network
   rather than by a broken set-up. During the control run the stack may contact its vendors as it
   normally would; unplugcheck itself still connects only to the stack's API on loopback.

### Backends

| Backend | Needs | How the network is denied |
|---|---|---|
| `unshare` (default, Linux) | unprivileged user namespaces | `unshare --user --map-root-user --net --mount --pid`: new namespaces for this run only. When the drill ends, the PID namespace ends and every process started in it stops. |
| `docker` | access to the Docker daemon, the stack image and a local Python image (`--probe-image`, default `python:3.12-slim`) | a probe container with `--network none` (all capabilities dropped except binding port 53, read-only, no new privileges); the stack container joins its namespace with `--network container:…`. Both are removed afterwards. Images are never pulled (`--pull never`). Options that change networking or privileges (`--network`, `-p`, `--privileged`, `--cap-add` and similar) are refused in `--docker-arg`. |

In the `unshare` backend the stack runs as "root" inside its own user namespace, which maps to
your ordinary user outside it; it cannot do anything your user could not. Some programs behave
differently when they believe they are root, which is a known limit.

**Nothing on the host is changed.** No firewall rule, route, DNS setting or file is touched;
the resolver change exists only inside the sandbox's mount namespace. Because the stack gets its
own loopback, the drill can run while your live instance keeps serving on the same port.

**Already-running services** cannot be cut off without root, so the drill does not try. Options
that need root, for you to use by hand on a test machine, are documented here but not automated:

- `sudo systemd-run --pty -p PrivateNetwork=yes …` to start the service in a private network
  namespace (temporary unit, gone when it stops);
- `docker network disconnect <network> <container>` on a test container, reconnecting afterwards;
- a temporary nftables rule that rejects output for the service's user (`meta skuid`), added to a
  ruleset you delete afterwards. Never make such a rule persistent on a production host.

On Ubuntu 23.10 and later, AppArmor restricts unprivileged user namespaces by default
(`kernel.apparmor_restrict_unprivileged_userns=1`). The drill then reports that it cannot create
the sandbox; use the `docker` backend, or relax the restriction on a test machine only.

### From failures to ledger rows and breakers

Each probe ends as `pass`, `fail` or `skipped`. A failure is **attributed to the network** when:

- with `--control`: the same probe passed with the network allowed (the control run decides);
- without `--control`: the stack asked for an external name during that phase (start-up for the
  `start` probe), or its error or output contains a network error.

The verdict is `failed` when at least one failure is attributed to the network; `inconclusive`
when failures were not attributed, or when no completion, embedding or smoke command passed;
`passed` otherwise. Exit status: 0 passed, 5 failed, 6 inconclusive, 2 the drill could not run.

The drill report (`unplugcheck-drill.json`, schema `drill.schema.json`) has its own report hash.
`unplugcheck scan --drill unplugcheck-drill.json` merges it, after checking the hash:

| What the drill saw | Ledger row | Evidence | Breaker |
|---|---|---|---|
| A probe failed, attributed, and the stack asked for host *H* | `egress:drill:<runtime>:H`, requirement `runtime_required` | observed | UC-B07 (caps at L1) |
| A probe failed, attributed, no host name seen | `egress:drill:<runtime>:(not identified)` | observed | UC-B07 |
| The stack asked for *H* but every probe passed | `egress:drill:<runtime>:H`, requirement `runtime_optional` | observed | none by itself |

When *H* matches the target of an existing row, the observation is also added to that row. A row
that said a feature was switched off is set to enabled and tagged `contradicted-by-drill`, which
can trigger UC-B03. Controller and jurisdiction for *H* come from the dataset, as for any row.

**L4** is given only when the evidence collected triggers no breaker **and** every AI runtime the
scan found has a merged drill that `passed`. Runtimes without a drill are listed as "not drilled"
and the level stays at most L3. Without any drill report, UC-B07 is listed as not assessed.

### What a drill does not show

- It shows what happened in one run, for the version recorded in the report (runtime version from
  the API, the SHA-256 of the start executable, or the image id). Another version, model or
  configuration needs another drill.
- A passing drill does not show that the stack never contacts anyone: it can try, fail quietly
  and carry on. Those attempts are listed (`attempted_hosts`) but only the names it looked up
  are seen; connections to literal IP addresses fail without a trace.
- Programs that do their own DNS over HTTPS, or that read a different resolver configuration, are
  not logged by the resolver; their failures still show in the probes.
- Built-in probes cover listing models, one completion and one embedding. Features such as web
  search, document retrieval, speech or tool calling need your own `--smoke` command.
- Open WebUI's model list and chat need an API key (`--api-key-env NAME`; only the variable
  name is recorded). Without one, only start-up and health are tested and the verdict is
  `inconclusive` unless start-up fails.

### Lab findings and smoke tests

`--context lab` marks drills run on hosts you own for the lab study; `--context smoke-test`
marks checks of the tool itself (for example on a throwaway machine). The context is inside the
hash, is shown in every report, and a scan that merges a smoke-test drill says so in bold.
Smoke tests are never lab findings.
