# Jurisdiction dataset

`src/unplugcheck/data/jurisdiction/v0.yaml` is a small seed dataset (42 organisations, version 0.2)
mapping service domains and Hugging Face namespaces to controlling organisations and their
countries. It is licensed CC-BY-4.0.

## Rules

- Every fact has a source URL: the organisation's country and basis, each domain, and each
  Hugging Face namespace. A test enforces this.
- Countries are ISO 3166-1 alpha-2 codes, or `null` where no reliable source states one
  (for example the vLLM project, Debian).
- `basis` says what the country rests on (incorporation, governing law in terms, registered
  office, headquarters).
- `other_countries` records significant other establishments (for example Hugging Face's
  French company), shown as "also" in reports.
- Each entry carries a `reviewed` date. Entries are re-checked before each release; the
  maintainer helper `tools/check_sources.py` confirms source URLs still resolve (it uses the
  network and is never called by the scanner).

## Known ambiguities

- **Hugging Face**: Wikidata gives its headquarters as Paris, while its terms of service name
  Hugging Face, Inc., a Delaware corporation, under New York law. The dataset uses `US` with
  `FR` in `other_countries`.

- **LVFS (fwupd.org)**: its privacy report names a data controller registered with the UK ICO,
  while the service's data is stored in AWS in Oregon, USA, and the Linux Foundation infrastructure
  team has access. The dataset uses `GB` with `US` in `other_countries`.
- **npm registry**: npm's terms send legal notices to GitHub, Inc., so `registry.npmjs.org` is
  attributed to GitHub (parent Microsoft).

## Corrections

Open an issue or pull request with the change and a public source. Please do not submit facts
from memory.
