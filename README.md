# unplugcheck

**unplugcheck lists what your self-hosted AI still depends on (update channels, model hubs, telemetry, GPU licence servers), who controls each one and in which jurisdiction, and how strong the evidence is. Offline, read-only, your own hosts only.**

`unplugcheck` is a read-only, offline auditor for local and private AI stacks (Ollama, vLLM,
llama.cpp, LM Studio, Open WebUI). It builds a **dependency ledger** of every residual tie it
can find (telemetry and phone-home features, external AI API endpoints, package, container
and model update channels, and the models themselves), grades the evidence behind each row,
names the controlling organisation and its jurisdiction from a sourced open dataset, and
gives a single **weakest-link level** (L0–L4) under the project's own published rubric. A
**disconnect drill** runs your stack's own smoke test with the network denied and records what breaks.

> **Status: pre-alpha (0.1.0).** Not yet published to PyPI or a container registry, so install from the repository for now.
> The rubric is a draft for public comment.

## Install and run

With [pipx](https://pipx.pypa.io/) (PyPI release coming soon; until then, install from the repository as shown below):

```sh
pipx install unplugcheck && unplugcheck scan
```

From the repository today:

```sh
pipx install git+https://github.com/iampelumiade/unplugcheck.git && unplugcheck scan
```

or, from a container that cannot reach the network and sees the host read-only:

```sh
docker run --rm --network none -v /:/host:ro unplugcheck scan --root /host
```

(The image runs as an unprivileged user. Root-only files, such as other users' process
environments, Docker's state files and fwupd's database, are then reported as unreadable. Add
`--user 0` if you want them read; the host stays mounted read-only.)

Until the first release, install from a clone:

```sh
git clone https://github.com/iampelumiade/unplugcheck.git && cd unplugcheck
pipx install .            # or: python3 -m pip install .
unplugcheck scan
docker build -t unplugcheck .   # then the docker run line above
```

A typical scan finishes in seconds; hashing large model files takes longer
(`--hash skip` is faster, but then digests are not verified and the level is capped at L2).

## Quick start

```sh
unplugcheck scan                                  # summary on screen
unplugcheck scan --out ./report                   # also writes JSON + Markdown
unplugcheck scan --config ~/stack/compose.yaml    # include a Docker Compose stack
unplugcheck scan --models /srv/models             # extra model folder
unplugcheck scan --fail-below L2                  # exit 3 in CI if below L2
unplugcheck scan --import dave.json               # add another tool's results
unplugcheck scan --baseline old.json              # what changed since last time
unplugcheck rubric                                # print the rubric in use
```

Example summary (from the test fixtures, not a real host):

```
unplugcheck 0.1.0: level L1 (Local inference, live external ties)
  rubric v0 (project's own draft), dataset v0.2, 14 ledger rows, 12 with known jurisdiction
  capped at L1 by UC-B02: cloud_api:vllm:api.openai.com
  capped at L1 by UC-B03: cloud_api:ollama:ollama.com
  capped at L2 by UC-B05: update_channel:apt:archive.ubuntu.com, ... (+1 more)
  AI components: ollama, vllm
  limitations: 1 (see the report)
  report hash sha256:e186a37a…
  Not a certification: this lists dependencies found; it does not make a stack sovereign or compliant.
```

## What it reads (v0.1)

| Area | Sources |
|---|---|
| Runtimes | running processes (`/proc` command lines and, where permitted, environments), the Ollama systemd unit and drop-ins, home-directory footprints, macOS app bundles, Compose files you pass with `--config`, and containers (see below) |
| Telemetry and cloud features | documented switches for vLLM usage stats, Hugging Face Hub telemetry and offline mode, Ollama cloud features and desktop updater, Open WebUI version check, OpenTelemetry export and bundled Chroma (PostHog) telemetry, LM Studio update checks |
| External AI endpoints | `*_BASE_URL`/`*_API_BASE`-style variables and llama.cpp/vLLM arguments; secrets are never stored |
| MCP clients | Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, GitHub Copilot CLI, Gemini CLI, Zed and Codex configuration files, plus project `mcp.json` files given with `--config`: remote MCP servers, and registries that `npx`, `uvx` or `docker run` servers are fetched from |
| Update channels | apt (`.list` and deb822), dnf/yum, pip config, Docker registry mirrors, containers `registries.conf`, Ollama registries, Hugging Face model ids, fwupd/LVFS firmware remotes |
| Models | Ollama store, Hugging Face cache, LM Studio folders, `--models` folders; GGUF and safetensors headers, licence and origin hints, SHA-256 |
| Hardware | GPUs (PCI), NVIDIA/AMD/Intel kernel drivers and versions, video BIOS and GSP firmware, CUDA and ROCm versions, the NVIDIA licensing client (`nvidia-gridd`), and the last fwupd Host Security ID (HSI) |
| Containers | Docker's state files (`/var/lib/docker/containers`); on the live host, if those are not readable, `docker ps`/`docker inspect` on the **local socket only** (`--no-docker` turns this off) |

Every ledger row says where its evidence came from and how strong it is:
`observed` › `configured` › `vendor_documented` › `declared` › `unknown`.
See [docs/method.md](docs/method.md).

## Outputs

`--out DIR` writes the same report five ways:

| File | Format |
|---|---|
| `unplugcheck-report.json` | the full report (JSON Schema in `src/unplugcheck/schema/`) |
| `unplugcheck-report.md` | Markdown |
| `unplugcheck-report.html` | one self-contained page: no scripts, no external assets, no network requests |
| `unplugcheck-report.sarif` | SARIF 2.1.0, one result per triggered breaker, for code-scanning dashboards |
| `unplugcheck-report.cdx.json` | CycloneDX 1.6: models, hardware, runtimes and containers as components, dependencies as services |

`--format html|sarif|cyclonedx|json|markdown` prints one of them instead of the summary.

## Bring in other tools' results

unplugcheck reads, rather than re-implements, the tools that already do hardening checks and
traffic recording ([docs/integrations.md](docs/integrations.md)):

```sh
unplugcheck scan --import dave-report.json --import iscooked.json \
                 --import egress:/var/log/llm-egress-watch --import aibom.cdx.json
```

- **Dave** (JSON or SARIF) and **iscooked** (JSON) findings appear in their own section, credited
  to the tool, and do not change the unplugcheck level.
- **llm-egress-watch** logs become `egress` rows. If traffic is seen to a destination that the
  configuration said was switched off, the row is marked `contradicted-by-egress` and counts as on.
- **CycloneDX ML-BOMs** add declared licence, origin and hashes; a declared SHA-256 that matches a
  model file on the host is attached to that model.

## Track changes

```sh
unplugcheck scan --out ./today --baseline ./last-week/unplugcheck-report.json --fail-on-regression
unplugcheck diff last-week.json today.json
```

A regression is a lower level, a new breaker, or a feature that was off and is now on (exit status 4).

## Disconnect drill

```sh
# start the stack in an unprivileged sandbox with only loopback, and probe it
unplugcheck drill --runtime ollama --start "ollama serve" --model llama3.2:1b --embedding --control --out ./drill
# or from an image already on this machine (nothing is pulled)
unplugcheck drill --runtime ollama --backend docker --image ollama/ollama \
    --docker-arg="-v ollama:/root/.ollama" --out ./drill
# merge it: assesses UC-B07, and allows L4 when every runtime found passed a drill
unplugcheck scan --drill ./drill/unplugcheck-drill.json
```

The drill records which names the stack asked for while offline, which probes failed, and maps
each failure to ledger rows (evidence grade `observed`) and breaker UC-B07. Nothing on the host is
changed. See [docs/method.md, section 7](docs/method.md#7-the-disconnect-drill-v02).

## Honest limits

- **It finds dependencies; it does not prove their absence.** A clean result means the
  checks in this version found nothing, not that nothing exists.
- **No level says your stack is sovereign, secure or compliant.** The L0–L4 rubric is this
  project's own method, not a standard or a certification.
- L4 needs a passing disconnect drill for every runtime found. A drill shows one run of one
  version; it cannot see connections the stack attempts to literal IP addresses. Licence-daemon detection covers
  the NVIDIA License System client only, and it cannot tell a cloud (CLS) from an on-premises (DLS)
  licence server without reading the client token, which it never does; that case counts as external.
- Hardware inventory is Linux-only (sysfs and procfs).
- It reads configuration and state; it does not watch traffic. Use an egress monitor for that.
- Running as an ordinary user, other users' process environments are unreadable; those
  switches are reported as `unknown`, which counts against the level.
- Jurisdiction means the controlling organisation's legal home as stated in public sources,
  not legal advice about which laws apply to you.

## Ethics

Read-only, offline, no telemetry of its own. Only run it on systems you own or are authorised
to assess. See [docs/ethics.md](docs/ethics.md).

## Works with others

unplugcheck aims to complement, not replace, existing tools: egress monitors, AI security
scanners such as Dave and iscooked, and SBOM tooling. It imports their results and exports SARIF
and CycloneDX so its own findings fit into the same dashboards.

## Contributing

Contributions are welcome, especially new collectors, corrections to the jurisdiction data
(with a source) and challenges to the rubric. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Code and rubric: Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)).
Jurisdiction dataset: CC-BY-4.0 ([data/jurisdiction/LICENCE.md](src/unplugcheck/data/jurisdiction/LICENCE.md)).
