# Ethics and safe use

unplugcheck is designed to be safe to run and honest about what it says.

## Only systems you own or are authorised to assess

Run it on your own machines, or on systems where you have written permission. The project's
own published findings come only from hosts the maintainers own.

## Read-only

- It opens files for reading only and never changes configuration, services or models.
- It runs no commands, with one exception. When scanning the live host and Docker's state files
  are not readable, it runs `docker ps` and `docker inspect`. These are read-only, use a 10-second
  timeout, and always target the local socket (`--host unix:///var/run/docker.sock`), so a remote
  `DOCKER_HOST` or context is never contacted. `--no-docker` turns this off.
- fwupd's database is opened read-only and immutable, so no lock or journal files are written.
- It never reads NVIDIA licensing client tokens; it only counts them.
- `unplugcheck scan` does not run the AI tools it inspects. `unplugcheck drill` does, and only
  when you ask: it starts the stack you name, in a sandbox with no network, and runs its smoke
  test. It changes nothing on the host (no firewall rule, route, DNS setting or file) and
  stops everything it started. See [method.md, section 7](method.md#7-the-disconnect-drill-v02).
- The container instructions mount the host read-only (`:ro`).

## Offline, no telemetry

- The scanner makes no network calls; a test enforces this. The drill's probes talk only to
  the stack's API on loopback inside the sandbox, and `--url` must be a loopback address. The HTML report loads nothing from
  the network either.
- It sends nothing anywhere. Reports are written only where you ask.
- Running the container with `--network none` makes this checkable.

## Secrets

Values of variables whose names look secret (keys, tokens, passwords) are never stored; URLs
are stripped of credentials and query strings before they enter a report. Still review a
report before sharing it: it contains host paths, model names and endpoints.

## Careful claims

- A level reports which dependencies were found, under the project's own rubric. It is not a
  certification and never says a stack is sovereign, secure or compliant.
- "Unknown" is reported as unknown and counts against the level; it is never treated as "off".
- Jurisdiction data states where an organisation is established according to cited sources.
  It is not legal advice.
