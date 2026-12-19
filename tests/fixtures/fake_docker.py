"""A stand-in for the docker CLI, for testing the drill's docker backend without a Docker daemon.

Containers are emulated with unprivileged namespaces: the probe container gets its own user and
network namespace (only loopback), and the stack "container" joins it with nsenter, as
`--network container:<name>` would. State lives in $FAKE_DOCKER_STATE. Every call is logged
to calls.jsonl there so tests can check the arguments the drill used.
"""

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

state = Path(os.environ["FAKE_DOCKER_STATE"])
state.mkdir(parents=True, exist_ok=True)
args = sys.argv[1:]
with open(state / "calls.jsonl", "a") as fh:
    fh.write(json.dumps([a if len(a) < 200 else "<long>" for a in args]) + "\n")


def opt(name):
    return args[args.index(name) + 1] if name in args else None


if args[:2] == ["image", "inspect"]:
    print("sha256:" + "f" * 64)
    sys.exit(0)

if args[0] == "run" and "-i" in args:  # probe container
    name = opt("--name")
    i = args.index("--entrypoint")
    cmd = [sys.executable] + args[i + 3:]  # skip "python", image
    if opt("--network") == "none":
        cmd = ["unshare", "--user", "--map-root-user", "--net", "--"] + cmd
    p = subprocess.Popen(cmd)
    (state / f"{name}.pid").write_text(str(p.pid))
    sys.exit(p.wait())

if args[0] == "run" and "-d" in args:  # stack container
    name = opt("--name")
    side = opt("--network").split(":", 1)[1]
    pid = (state / f"{side}.pid").read_text()
    rest = args[args.index("--network") + 2:]
    while rest and rest[0] in ("-v", "-e"):
        rest = rest[2:]
    cmd = rest[1:]  # drop the image name
    log = open(state / f"{name}.log", "wb")
    p = subprocess.Popen(["nsenter", "--preserve-credentials", "--user", "--net", "--target", pid, "--"] + cmd,
                         stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    (state / f"{name}.pid").write_text(str(p.pid))
    print("fakecontainerid")
    sys.exit(0)

if args[0] == "logs":
    sys.stdout.write((state / f"{args[1]}.log").read_text())
    sys.exit(0)

if args[0] == "exec":
    pid = (state / f"{args[1]}.pid").read_text()
    sys.exit(subprocess.run(["nsenter", "--preserve-credentials", "--user", "--net", "--target", pid, "--"] + args[2:]).returncode)

if args[:2] == ["rm", "-f"]:
    for n in args[2:]:
        f = state / f"{n}.pid"
        if f.exists():
            try:
                os.killpg(int(f.read_text()), signal.SIGKILL)
            except OSError:
                try:
                    os.kill(int(f.read_text()), signal.SIGKILL)
                except OSError:
                    pass
    sys.exit(0)

print(f"fake docker: unsupported {args[:2]}", file=sys.stderr)
sys.exit(1)
