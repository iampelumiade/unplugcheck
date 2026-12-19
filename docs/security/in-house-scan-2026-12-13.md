# In-house security scan, 13 December 2026

Scan of `unplugcheck` at `6316aab2e446a93608e08830340716ce9025bea2` (`main`).
Line numbers below refer to that commit. Fixes landed afterwards on the security-scan branch and are marked **Fixed**.

This is a read-only audit of the tool and its packaging. It does not certify a host, and it does not publish a release.

## How the scan was run

Everything ran on this machine. Source was not uploaded to Semgrep Cloud, GitHub code scanning, or any other hosted scanner.

| Tool | Version | What it covered |
|---|---|---|
| Semgrep OSS | 1.189.0 | Community Python rules at `42b26ef` (337 rules under `python/`), `--metrics=off`, `--disable-version-check`. The workflow uses the smaller rule file in `.semgrep/` so CI does not download a rule pack and does not fail on the false positives below. |
| Bandit | 1.9.4 | `src/` and `tools/` |
| pip-audit | 2.10.1 | Installed runtime dependency `PyYAML==6.0.4`, and the dev extra set. Package names and versions go to the PyPI advisory API. Source does not. |
| osv-scanner | 2.7.1 | Same dependency set, offline, after a local PyPI database download |
| gitleaks | 8.30.1 | Working tree and `git log --all` (5 commits). Output redacted. |
| trufflehog | 3.100.1 | Filesystem and git history, `--no-verification` |
| Trivy | 0.77.0 | `filesystem` and `config`, vulnerability database downloaded first, then `--offline-scan` |
| npm audit | not run | No `package.json`, lockfile, or other JavaScript package |
| Hand review |  | Command execution, path handling, deserialisation, secret handling, network use, and the release workflow |

No earlier workflow already ran this set. `ci.yml` lints, tests, and builds the image. `release.yml` publishes to PyPI. `.github/workflows/security-scan.yml` is new.

Pull request #6 and its branch `mcp/windows-paths` were not checked out, changed, or merged.

## Counts

Findings in the tree that was scanned. False positives are listed afterwards and are not in this table.

| Severity | Found | Still open after this branch |
|---|---|---|
| Critical | 0 | 0 |
| High | 3 | 0 |
| Medium | 10 | 10 |
| Low | 6 | 5 |

## High

### H1. Apt source URIs keep embedded credentials in the report

- **Where:** `src/unplugcheck/collectors/update_channels.py:53` and `:67`, stored by `_row` at `:31`.
- **Impact:** `docs/ethics.md` says URLs are stripped of credentials and query strings before they enter a report. Endpoint, MCP, and llama.cpp URLs do go through `safe_url`. Apt one-line and deb822 URIs were stored as the evidence detail in full. A private mirror of the form `https://user:password@mirror.example/ubuntu` would put that userinfo into JSON, Markdown, and HTML. The row target was already only the host. Pip and dnf details were checked with the same review and do not copy the raw URL.
- **Fix:** **Fixed.** Evidence text now passes through `safe_url` before it is stored. A regression test covers a one-line source and a deb822 source.
- **Status:** Fixed.

### H2. A fifo or device node in a scanned directory can stall the process

- **Where:** `src/unplugcheck/collectors/models.py:71` (`sha256_file`), also `src/unplugcheck/hostctx.py:91`, `src/unplugcheck/formats/gguf.py`, `src/unplugcheck/formats/safetensors.py`, and the import readers.
- **Impact:** `SECURITY.md` treats a hang on crafted input as in scope. `sha256_file` read until EOF. A `.gguf` name that is a fifo or a character device such as `/dev/zero`, which the Hugging Face cache walk hashes before it checks the format, never reaches EOF. `open()` of a fifo blocks until another process writes. Reproduced: hashing a fifo did not return within three seconds. `read_text` is capped at 2 MB once the open returns, but the open itself can still block.
- **Fix:** **Fixed.** Reads go through `open_regular`, which opens with `O_NONBLOCK` and continues only for a regular file. Procfs and sysfs files used by the hardware collector are regular files on Linux, and the existing tests still pass. A regression test places a fifo in a Hugging Face cache and another in place of `sources.list`. Imported JSON (CycloneDX, Dave, iscooked, SARIF) is also limited to the 64 MB cap `detect()` already used.
- **Status:** Fixed.

### H3. The PyPI publish action tracks a moving branch

- **Where:** `.github/workflows/release.yml` used `pypa/gh-action-pypi-publish@release/v1`. That name is the branch `release/v1`, not an immutable tag. The same file used floating major tags for checkout, setup-python, upload-artifact, and download-artifact. `ci.yml` used floating checkout and setup-python tags.
- **Impact:** The publish job has `id-token: write` and runs in the `pypi` environment. Anyone who can move `release/v1` changes the code that publishes this project. A compromised checkout action on the build job can change the wheel before upload. CI is a smaller blast radius (`contents: read` only) and is pinned in the same change.
- **Fix:** **Fixed.** Actions are pinned to these commits: checkout `v4.4.0` (`11d5960a`), setup-python `v5.6.0` (`a26af69b`), upload-artifact `v4.6.2` (`ea165f8d`), download-artifact `v4.3.0` (`d3f86a10`), gh-action-pypi-publish `v1.14.3` (`7245906f`, the commit `release/v1` pointed at on this date). Checkout sets `persist-credentials: false` (low finding L4).
- **Status:** Fixed. Bumping the pins later is a maintainer choice. See Decisions.

## Medium

These are open. They were not changed, apart from the 64 MB cap noted under H2.

### M1. `--root` is not a closed boundary

- **Where:** `src/unplugcheck/hostctx.py:52`. Callers include systemd `EnvironmentFile` values at `src/unplugcheck/collectors/runtimes.py:185` and `OLLAMA_MODELS` at `src/unplugcheck/collectors/models.py:316`.
- **Impact:** `p()` joins the path onto the root and strips a leading slash. A relative segment `..` is left in place, so `Path("/host") / "../../etc/passwd"` opens `/etc/passwd` when the file is read. Symlinks are followed. A scan with the host mounted at `/host` can therefore read files outside that mount. The default root `/` has nothing outside it.
- **Fix:** Resolve the path and reject anything that is not under the root, without breaking Hugging Face cache symlinks that stay inside the root. That changes which files a mounted-host scan reads, and therefore report hashes. Left for a decision.

### M2. Compose `env_file` is not confined

- **Where:** `src/unplugcheck/collectors/runtimes.py:253`.
- **Impact:** `env_file` is joined to the compose file's directory. An absolute path, or a path with `..`, is read from the machine running the scanner. That is expected for a file the operator passed with `--config`, and it is also how a compose file in a repository can point the scan at another file the user can read. URL values from that file follow the existing redaction rules.
- **Fix:** Document the behaviour, or refuse paths that leave the compose directory unless they are remapped under `--root`.

### M3. A crafted GGUF file can force a large skip or a deep walk

- **Where:** `src/unplugcheck/formats/gguf.py:57` to `:74`.
- **Impact:** Arrays are capped (`MAX_ARRAY` is 2^24) and strings are capped, so this is not the unbounded hang in H2. A nested non-scalar array still walks up to that cap, and a scalar array seeks by `element size * count`. A hostile model file can waste CPU. `RecursionError` on a very deep array is not turned into a ledger limitation.
- **Fix:** Cap total bytes skipped and nesting depth, and catch `RecursionError` as a metadata failure.

### M4. Safetensors header is loaded up to 100 MB

- **Where:** `src/unplugcheck/formats/safetensors.py:8` and `:22`.
- **Impact:** The JSON header is capped, then parsed in one piece. A header near that cap can use much more memory than 100 MB. It does not execute code.
- **Fix:** Lower the cap to the size real headers need, and reject non-regular files (already done in H2).

### M5. A bad egress log line aborts the scan

- **Where:** `src/unplugcheck/importers/egress.py:78` and `:79`.
- **Impact:** `int()` on `skipped` or `port` is outside the `ImportError_` / `OSError` handler in `apply_import`. A JSONL line with a non-numeric port raises, and the whole scan stops. `SECURITY.md` includes crash on crafted input.
- **Fix:** Catch `ValueError` and `TypeError` per line and count the line as skipped, which the importer already does for malformed JSON.

### M6. A baseline report is read with no size cap

- **Where:** `src/unplugcheck/diff.py:61` on the scanned commit. CycloneDX and the findings importers used the same unbounded `Path.read_text`; those two now stop at 64 MB.
- **Impact:** `unplugcheck diff` and `--baseline` read a file the operator names. A huge regular file can exhaust memory. A fifo now fails quickly (H2).
- **Fix:** Apply the same byte cap, and reject a document that does not parse.

### M7. CI scans the live runner and mounts its whole filesystem

- **Where:** `.github/workflows/ci.yml`, test job step "Self-scan of the runner", and the docker job `docker run --rm --network none -v /:/host:ro`.
- **Impact:** The summary is printed in the job log. The container has no network. Secret-like variable names are redacted, and `safe_url` drops userinfo and query strings. A value that is not named like a secret and is not a URL is not copied. The mount still includes the runner's `.git`, `/proc`, and home directory. `persist-credentials: false` (L4) stops checkout from writing a job token into `.git/config`.
- **Fix:** Scan a fixture tree, or mount only that tree. Keeping the smoke test is a product choice because it is how the project checks that a scan of `/` still runs.

### M8. Release and CI install Python tools without pins or hashes

- **Where:** `release.yml` runs `pip install build twine`. `ci.yml` runs `pip install ruff` and `pip install -e ".[dev]"`.
- **Impact:** The build job produces the files the publish job uploads. A replaced `build` or `twine` release, or a dependency of those packages, runs inside that job. Actions are now pinned. These pip lines are not.
- **Fix:** Install from a hashed requirements file and bump it on purpose.

### M9. The container base image is a floating tag

- **Where:** `Dockerfile:3`, `FROM python:3.12-slim`.
- **Impact:** The image is not published to a registry yet (the README says so). A moved tag changes what `docker build` in CI produces. A digest pin stops surprise changes and also stops automatic security fixes until the Dockerfile is updated.
- **Fix:** Pin a digest, and record how it will be refreshed.

### M10. `workflow_dispatch` can publish, and reviewer rules are outside the repo

- **Where:** `.github/workflows/release.yml` triggers on `release: published` and `workflow_dispatch`. The publish job sets only `id-token: write`, which replaces the workflow-level `contents: read` for that job. That is the right scope for Trusted Publishing. There is no stored PyPI token.
- **Impact:** A dispatch runs the workflow on the selected ref. If the PyPI project trusts this workflow filename and the `pypi` environment without required reviewers, a person with permission to dispatch can publish that ref. Environment protection is configured on GitHub, not in this repository, so this scan cannot see it. The publish job also might need `actions: read` to download the dist artifact. If the first real publish fails for that reason, it fails closed.
- **Fix:** Confirm the environment settings. Consider limiting publish to a published release. Do not publish as part of this work.

## Low

### L1. Container ids are passed to `docker inspect` without an end-of-options marker

- **Where:** `src/unplugcheck/collectors/containers.py:110`.
- **Impact:** The command is a list, `shell` is not set, `--host` is fixed to the local socket, `DOCKER_*` is stripped from the environment, and the timeout is 10 seconds. Ids come from `docker ps` JSON. A hostile local daemon could return an id that the docker CLI treats as a flag. A normal daemon issues hex ids. This is not command injection.
- **Fix:** Insert `--` before the ids.
- **Status:** Open.

### L2. The dataset link checker does not restrict URL schemes

- **Where:** `tools/check_sources.py:32`.
- **Impact:** This script is not part of the scanner and is not in the wheel. It opens source URLs from the jurisdiction dataset. A `file:` URL in that dataset would be read. The dataset is maintainer-edited. Bandit's matching warning on `tools/wikidata_lookup.py:21` is a false positive: that URL is the fixed Wikidata API.
- **Fix:** Allow only `https`.
- **Status:** Open.

### L3. The image has no `HEALTHCHECK`

- **Where:** `Dockerfile`. Trivy config and filesystem both reported `DS-0026` at low severity, and nothing else. No vulnerable packages and no secrets.
- **Impact:** The image is a one-shot CLI, not a service. A health check would not observe a useful condition.
- **Fix:** None recommended.
- **Status:** Accepted.

### L4. Checkout kept a job token in the workspace

- **Where:** `actions/checkout` default `persist-credentials: true`, in CI and in the release build job. The docker job mounts `/`.
- **Impact:** The token is written into `.git/config`. The scanner does not parse that file. Combined with M7 it is still broader than the job needs.
- **Fix:** **Fixed.** `persist-credentials: false` on every checkout in `ci.yml`, `release.yml`, and `security-scan.yml`.
- **Status:** Fixed.

### L5. Safetensors metadata is copied into the report in full

- **Where:** `src/unplugcheck/collectors/models.py:308`. GGUF metadata keeps an allow-list (`_gguf_extra`).
- **Impact:** Every `__metadata__` string is stored. A model file can carry an unexpected value into the report. This is not a typical place for an API key, and the report is written only where the operator asks.
- **Fix:** Keep a short allow-list, as GGUF already does.
- **Status:** Open.

### L6. CI downloads the SARIF schema from a moving branch

- **Where:** `.github/workflows/ci.yml`, the step that curls `oasis-tcs/sarif-spec` branch `main`.
- **Impact:** The file is a test oracle, not executable project code. A changed schema can fail CI or, less likely, weaken a test. It is not pinned or hashed.
- **Fix:** Vendor the schema or pin a commit and a checksum.
- **Status:** Open.

## False positives

| Source | Where | Why it is not a defect |
|---|---|---|
| Bandit B404 and B603, Semgrep `dangerous-subprocess-use-audit` (severity ERROR in the community pack) | `collectors/containers.py:21` and `:85` | The only subprocess call. It uses an argument list, does not set `shell=True`, pins `--host`, and times out. The project test `test_only_the_container_inventory_runs_a_command` locks that in. The residual issue is L1, not shell injection. |
| Semgrep `is-function-without-parentheses` | `netutil.py:57` | `is_loopback`, `is_private`, `is_link_local`, and `is_unspecified` are properties on `ipaddress` objects. Calling them would be wrong. |
| Semgrep `string-concat-in-list` | `exporters/html.py:50`, `report.py:53`, `:92`, `:113` | Adjacent string literals inside a list, split for line length. They are static text. HTML values go through `html.escape`. |
| Semgrep `python37-compatibility-importlib2` | `jurisdiction.py:11`, `rubric.py:6` | `requires-python` is `>=3.10`. `importlib.resources` is the intended API. |
| Bandit B310 | `tools/wikidata_lookup.py:21` | The URL is the constant `https://www.wikidata.org/w/api.php`. See L2 for the other tool. |

## Checked, and not filed

- **Command injection.** No `os.system`, `os.popen`, `shell=True`, or string evaluated as a command under `src/`.
- **Deserialisation.** Rubric, dataset, compose, and model-card YAML use `yaml.safe_load`. JSON and TOML use the standard libraries. No pickle, marshal, or `eval`. A self-referential YAML alias on PyYAML 6.0.4 returned a shared dict and did not hang in a direct check. fwupd's database is opened `mode=ro&immutable=1` with a fixed SQL statement.
- **Secrets in git.** gitleaks and trufflehog reported no leaks on the working tree or on the five commits in history. Trivy secret scanning reported none. Test fixtures contain placeholder values used to assert redaction. Those strings are not live credentials, and the secret scanners did not flag them.
- **Dependencies.** pip-audit and osv-scanner reported no known vulnerabilities for `PyYAML==6.0.4` or for the dev extra set installed in a clean environment. There is no lockfile, so this is the resolved version on this date, not a future install.
- **Network.** No socket or HTTP client is imported under `src/unplugcheck`. A unit test enforces that. The HTML report sets `default-src 'none'` and escapes text. Maintainer scripts under `tools/` do use the network and are not installed with the package.
- **Endpoint redaction.** Variable names that look like secrets are omitted. Other URLs in runtime configuration use `safe_url`. A pip `index-url` with userinfo was checked: the report kept the host and the key name, not the userinfo.
- **Workflow permissions.** Both existing workflows set `contents: read`. Only the publish job adds `id-token: write`. The new scan workflow is `contents: read` and does not upload SARIF.

## Fixes on this branch

- H1, H2, H3, and L4, as marked above.
- Imported JSON stops at 64 MB (part of H2).
- Tests: `test_apt_credentials_stay_out_of_the_report` and `test_fifo_in_a_model_cache_does_not_stall`. `pytest`: 99 passed, 1 skipped. `ruff check` passed. The three local Semgrep rules reported 0 findings.
- No README claim was widened. `docs/ethics.md` already required credential stripping. The apt collector now matches that sentence. No release was tagged or published.

## Decisions for the maintainer

1. Confirm the GitHub environment `pypi` requires a reviewer, and decide whether `workflow_dispatch` should remain able to publish (M10). Do not publish from this pull request.
2. Decide whether to hash-pin `build`, `twine`, and `ruff` (M8). Action SHAs are pinned. Pip is not.
3. Decide whether to pin `python:3.12-slim` to a digest (M9). The image is still unpublished.
4. Decide whether the CI smoke test should keep scanning the live runner and mounting `/` (M7).
5. Path checks M1 and M2 change scan results. They need an explicit choice before anyone tightens them.
6. M3, M4, M5, M6, L1, L2, L5, and L6 are smaller follow-ups. L3 needs no change.
