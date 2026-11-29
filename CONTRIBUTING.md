# Contributing to unplugcheck

Thank you for helping. This project is built in public and every contributor is credited
in the [CHANGELOG](CHANGELOG.md) and release notes.

## Ground rules

- Be kind; see the [Code of Conduct](CODE_OF_CONDUCT.md).
- **Evidence over opinion.** Every claim the tool makes about a product (a telemetry switch,
  a default, an endpoint) must cite a public source: vendor documentation or the product's
  own source code, linked to a specific file or page.
- **Nothing invented in the data.** Jurisdiction entries need a source URL for every fact.
  If a fact cannot be sourced, leave it `null`. See [docs/jurisdiction-data.md](docs/jurisdiction-data.md).
- **Read-only, offline.** The scanner must never write to the host, change settings or make a
  network call. A test fails if networking modules are imported under `src/`.
- **Careful wording.** Do not describe results as proving a stack is sovereign, secure or
  compliant. British spelling in docs and messages.
- **Real-world findings only from systems you own** or are explicitly authorised to assess.

## Development

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check .
pytest
```

Python 3.10+ and the standard library first; PyYAML is the only runtime dependency.
Tests build fake hosts on disk (fake config directories, tiny GGUF and safetensors files,
fake `/proc` entries). Please add a fixture-based test for each new collector or switch.

## Adding a collector or switch

1. Find the documented switch or default in the vendor's docs or source; note the URL.
2. Add the detection to the right module in `src/unplugcheck/collectors/`, with the source
   URL as `vendor_documented` evidence.
3. Map it to a ledger area and, if relevant, a breaker in the rubric.
4. Add a test with a fixture showing both the "on" and "off" states.

## Changing the rubric

The rubric (`src/unplugcheck/rubric/`) is versioned. Open an issue first describing the
change and its reasoning; changes that alter levels need a new rubric version and a
CHANGELOG entry.

## Commits and sign-off

Use clear commit messages. By contributing you agree your work is licensed under
Apache-2.0 (code) or CC-BY-4.0 (jurisdiction data). Please sign off commits
(`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org/).
