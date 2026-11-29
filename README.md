# unplugcheck

**What does your self-hosted AI still depend on, who controls it, and under which jurisdiction?**

`unplugcheck` is a read-only, offline auditor for local and private AI stacks (Ollama, vLLM,
llama.cpp, LM Studio, Open WebUI). It builds a **dependency ledger** of every residual tie it
can find (telemetry and phone-home features, external AI API endpoints, package, container
and model update channels, and the models themselves), grades the evidence behind each row,
names the controlling organisation and its jurisdiction from a sourced open dataset, and
gives a single **weakest-link level** (L0–L3 in v0.1) under the project's own published rubric.

> **Status: pre-alpha (0.1.0.dev0).** Not yet published to PyPI or a container registry.
> The rubric is a draft for public comment.

## Install and run

Once released, one command:

```sh
pipx install unplugcheck && unplugcheck scan
```

or, from a container that cannot reach the network and sees the host read-only:

```sh
docker run --rm --network none -v /:/host:ro unplugcheck scan --root /host
```

Until the first release, install from a clone:

```sh
git clone <this repository> && cd unplugcheck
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
unplugcheck rubric                                # print the rubric in use
```

Example summary (from the test fixtures, not a real host):

```
unplugcheck 0.1.0.dev0: level L1 (Local inference, live external ties)
  rubric v0 (project's own draft), dataset v0.1, 14 ledger rows, 12 with known jurisdiction
  capped at L1 by UC-B02: cloud_api:vllm:api.openai.com
  capped at L1 by UC-B03: cloud_api:ollama:ollama.com
  capped at L2 by UC-B05: update_channel:apt:archive.ubuntu.com, ... (+1 more)
  AI components: ollama, vllm
  report hash sha256:e9dead2f…
  Not a certification: this lists dependencies found; it does not make a stack sovereign or compliant.
```

## What it reads (v0.1)

| Area | Sources |
|---|---|
| Runtimes | running processes (`/proc` command lines and, where permitted, environments), the Ollama systemd unit and drop-ins, home-directory footprints, macOS app bundles, Compose files you pass with `--config` |
| Telemetry and cloud features | documented switches for vLLM usage stats, Hugging Face Hub telemetry and offline mode, Ollama cloud features and desktop updater, Open WebUI version check, LM Studio update checks |
| External AI endpoints | `*_BASE_URL`/`*_API_BASE`-style variables and llama.cpp/vLLM arguments; secrets are never stored |
| Update channels | apt (`.list` and deb822), dnf/yum, pip config, Docker registry mirrors, containers `registries.conf`, Ollama registries, Hugging Face model ids |
| Models | Ollama store, Hugging Face cache, LM Studio folders, `--models` folders; GGUF and safetensors headers, licence and origin hints, SHA-256 |

Every ledger row says where its evidence came from and how strong it is:
`observed` › `configured` › `vendor_documented` › `declared` › `unknown`.
See [docs/method.md](docs/method.md).

## Honest limits

- **It finds dependencies; it does not prove their absence.** A clean result means the
  checks in this version found nothing, not that nothing exists.
- **No level says your stack is sovereign, secure or compliant.** The L0–L4 rubric is this
  project's own method, not a standard or a certification.
- v0.1 does not inspect GPU drivers, firmware or licence daemons (UC-B06 is "not assessed"),
  and cannot run the disconnect drill, so it never reports L4.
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
scanners such as Dave and iscooked, and SBOM tooling. SARIF and CycloneDX output and importers
are planned for v0.1 (see [CHANGELOG.md](CHANGELOG.md)).

## Contributing

Contributions are welcome, especially new collectors, corrections to the jurisdiction data
(with a source) and challenges to the rubric. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Code and rubric: Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)).
Jurisdiction dataset: CC-BY-4.0 ([data/jurisdiction/LICENCE.md](src/unplugcheck/data/jurisdiction/LICENCE.md)).
