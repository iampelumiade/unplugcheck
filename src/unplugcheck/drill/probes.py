"""The inside half of the disconnect drill. Standard library only, no unplugcheck imports.

This file runs *inside* the network-denied sandbox: as the first process of an unprivileged
user, network, mount and PID namespace (``unshare`` backend), or as a sidecar container that
shares a ``--network none`` network namespace with the stack (``docker`` backend). Keeping it
self-contained means the docker backend can pipe this file to ``python -`` in any Python image.

It (1) brings up loopback and checks that no route leaves the sandbox, (2) answers DNS on
127.0.0.1:53 with SERVFAIL and records each name asked for, (3) starts the stack if asked,
(4) runs the probes (list models, one completion, one embedding, the operator's own smoke
command) against the local API, and (5) prints one JSON document on standard output.

Nothing here ever connects outside the sandbox. Response bodies, prompts and log lines are not
kept, apart from short, redacted log lines that look like network errors.
"""

from __future__ import annotations

import errno
import json
import os
import re
import signal
import socket  # nosemgrep: unplugcheck-scanner-stays-offline -- loopback checks in the no-network sandbox
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request  # nosemgrep: unplugcheck-scanner-stays-offline -- local API in the no-network sandbox

PROMPT = "Reply with the single word OK."
NET_ERROR = re.compile(
    r"temporary failure in name resolution|name or service not known|nodename nor servname|getaddrinfo|eai_again"
    r"|network is unreachable|enetunreach|no route to host|could not resolve|failed to resolve|unable to resolve"
    r"|dial tcp|lookup [\w.-]+ on |max retries exceeded|newconnectionerror|connecterror|connection error"
    r"|localentrynotfounderror|couldn't connect to|could not connect to|offline mode|hf_hub_offline"
    r"|server misbehaving|i/o timeout|curl error|ssl: |certificate verify",
    re.I,
)
_URL = re.compile(r"https?://([A-Za-z0-9.-]+)", re.I)
_HOSTISH = re.compile(r"(?:host=['\"]|lookup |resolve host:? ['\"]?|resolve ['\"]?)([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)", re.I)
_LONG = re.compile(r"[A-Za-z0-9_\-]{32,}|[A-Za-z0-9+/=]{48,}")
_SECRETISH = re.compile(r"((?:key|token|secret|passw\w*|auth\w*|cookie)\s*[=:]\s*)\S+", re.I)
_QUERY = re.compile(r"(https?://[^\s?#'\"]+)[?#][^\s'\"]*", re.I)

READY_PATH = {"ollama": "/api/version", "llama.cpp": "/health", "vllm": "/health", "open-webui": "/health",
              "lm-studio": "/v1/models",
              "openai": "/v1/models", "custom": None}

_phase = "setup"
_dns: list[dict] = []
_dns_lock = threading.Lock()


# --------------------------------------------------------------------------- sandbox checks
def loopback_up() -> str | None:
    """Set IFF_UP on lo with ioctl (no `ip` binary needed). Returns an error text or None."""
    try:
        import fcntl
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ifr = struct.pack("16sH14s", b"lo", 0, b"\0" * 14)
        flags = struct.unpack("16sH14s", fcntl.ioctl(s.fileno(), 0x8913, ifr))[1]  # SIOCGIFFLAGS
        fcntl.ioctl(s.fileno(), 0x8914, struct.pack("16sH14s", b"lo", flags | 0x1, b"\0" * 14))  # SIOCSIFFLAGS
        s.close()
        return None
    except OSError as exc:
        return f"could not bring up loopback: {exc}"


def route_out_exists() -> bool:
    """True when the kernel has a route to a public address. A UDP connect() sends no packet."""
    for fam, addr in ((socket.AF_INET, ("192.0.2.1", 9)), (socket.AF_INET6, ("2001:db8::1", 9))):
        try:
            s = socket.socket(fam, socket.SOCK_DGRAM)
        except OSError:
            continue
        try:
            s.connect(addr)
            return True
        except OSError as exc:
            if exc.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                return True
        finally:
            s.close()
    return False


def interfaces() -> list[str]:
    try:
        return sorted(n for _, n in socket.if_nameindex())
    except OSError:
        return []


def override_resolver(tmpdir: str) -> str | None:
    """Point /etc/resolv.conf at 127.0.0.1 inside our own mount namespace (never the host's)."""
    try:
        import ctypes
        import ctypes.util
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        path = os.path.join(tmpdir, "resolv.conf")
        with open(path, "w", encoding="ascii") as fh:
            fh.write("# unplugcheck disconnect drill: logging resolver that answers SERVFAIL\n"
                     "nameserver 127.0.0.1\noptions attempts:1 timeout:1\n")
        hidden = []
        for d in ("/run/systemd/resolve", "/var/run/nscd"):  # resolvers reachable over Unix sockets
            if os.path.isdir(d) and libc.mount(b"tmpfs", d.encode(), b"tmpfs", 0, None) == 0:
                hidden.append(d)
        target = os.path.realpath("/etc/resolv.conf")
        if not os.path.exists(target):
            os.makedirs(os.path.dirname(target), exist_ok=True)
            open(target, "w").close()
        if libc.mount(path.encode(), target.encode(), None, 4096, None) != 0:  # MS_BIND
            return f"could not replace resolv.conf: {os.strerror(ctypes.get_errno())}"
        return None
    except OSError as exc:
        return f"could not replace resolv.conf: {exc}"


# --------------------------------------------------------------------------- logging resolver
def _qname(data: bytes) -> tuple[str, int, int]:
    i, labels = 12, []
    while i < len(data) and data[i]:
        n = data[i]
        labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    qtype = struct.unpack("!H", data[i + 1:i + 3])[0] if i + 3 <= len(data) else 0
    return ".".join(labels).lower(), qtype, i + 5


QTYPES = {1: "A", 28: "AAAA", 5: "CNAME", 33: "SRV", 16: "TXT", 65: "HTTPS", 12: "PTR", 15: "MX"}


def _servfail(data: bytes, end: int) -> bytes:
    hdr = bytearray(data[:12])
    hdr[2] = 0x80 | (data[2] & 0x79)  # QR=1, keep opcode and RD
    hdr[3] = 0x80 | 2  # RA=1, RCODE=SERVFAIL
    hdr[6:12] = b"\0" * 6
    return bytes(hdr) + data[12:end]


def _record(data: bytes) -> bytes | None:
    if len(data) < 17:
        return None
    name, qtype, end = _qname(data)
    with _dns_lock:
        _dns.append({"name": name, "type": QTYPES.get(qtype, str(qtype)), "phase": _phase})
    return _servfail(data, end)


def start_resolver() -> str | None:
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("127.0.0.1", 53))
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        t.bind(("127.0.0.1", 53))
        t.listen(16)
    except OSError as exc:
        return f"logging resolver not started: {exc}"

    def udp() -> None:
        while True:
            data, addr = u.recvfrom(4096)
            reply = _record(data)
            if reply:
                u.sendto(reply, addr)

    def tcp() -> None:
        while True:
            c, _ = t.accept()
            try:
                c.settimeout(2)
                n = struct.unpack("!H", c.recv(2))[0]
                reply = _record(c.recv(n))
                if reply:
                    c.sendall(struct.pack("!H", len(reply)) + reply)
            except (OSError, struct.error):
                pass
            finally:
                c.close()

    threading.Thread(target=udp, daemon=True).start()
    threading.Thread(target=tcp, daemon=True).start()
    return None


# --------------------------------------------------------------------------- HTTP probes
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never use a proxy


def http(base: str, path: str, body: dict | None, timeout: float, key: str | None) -> tuple[int | None, object, str]:
    headers = {"Content-Type": "application/json", "User-Agent": "unplugcheck-drill"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(base.rstrip("/") + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers=headers, method="POST" if body is not None else "GET")
    try:
        with _opener.open(req, timeout=timeout) as r:
            raw = r.read(8_000_000)
            status = r.status
    except urllib.error.HTTPError as exc:
        raw = exc.read(4000) if exc.fp else b""
        return exc.code, None, redact(raw.decode("utf-8", "replace"))[:200]
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return None, None, redact(str(getattr(exc, "reason", exc)))[:200]
    try:
        return status, json.loads(raw or b"null"), ""
    except ValueError:
        return status, None, "response was not JSON"


def redact(text: str) -> str:
    text = _QUERY.sub(r"\1?[query removed]", text)
    text = _SECRETISH.sub(r"\1[redacted]", text)
    return _LONG.sub("[redacted]", text)


def _hosts(text: str) -> list[str]:
    found = {m.lower().rstrip(".") for m in _URL.findall(text)} | {m.lower().rstrip(".") for m in _HOSTISH.findall(text)}
    return sorted(h for h in found if "." in h and not h.replace(".", "").isdigit())


def wait_ready(spec: dict, proc: subprocess.Popen | None) -> tuple[bool, str]:
    path = READY_PATH.get(spec["runtime"]) or "/"
    deadline = time.monotonic() + spec["ready_timeout"]
    last = ""
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return False, f"the start command exited with status {proc.returncode} before the API was ready"
        status, _, err = http(spec["base_url"], path, None, 5, None)
        if status is not None and 200 <= status < 300:
            return True, ""
        last = f"HTTP {status}" if status else err
        time.sleep(1)
    return False, f"API not ready after {spec['ready_timeout']} s ({last})"


def _mname(m: str | None) -> str | None:
    """Model names as recorded: a local file path is reduced to its file name."""
    if m and m.startswith(("/", "~", "./", "../")):
        return os.path.basename(m.rstrip("/"))
    return m


def _p(pid: str, status: str, detail: str = "", http_status: int | None = None, **extra) -> dict:
    return {"id": pid, "status": status, "detail": detail, "http_status": http_status, **extra}


def probe_all(spec: dict) -> tuple[list[dict], str | None]:
    """Run list, completion and embedding probes for the runtime. Returns probes and a version."""
    global _phase
    rt, base, to = spec["runtime"], spec["base_url"], spec["probe_timeout"]
    key = os.environ.get(spec["api_key_env"]) if spec.get("api_key_env") else None
    out: list[dict] = []
    version = None
    if rt == "custom":
        return out, None
    _phase = "version"
    if rt == "ollama":
        st, js, _ = http(base, "/api/version", None, 10, None)
        version = (js or {}).get("version") if isinstance(js, dict) else None
    elif rt == "vllm":
        st, js, _ = http(base, "/version", None, 10, None)
        version = (js or {}).get("version") if isinstance(js, dict) else None
    elif rt == "open-webui":
        st, js, _ = http(base, "/api/version", None, 10, None)
        version = (js or {}).get("version") if isinstance(js, dict) else None
    elif rt == "llama.cpp":
        st, js, _ = http(base, "/props", None, 10, None)
        version = (js or {}).get("build_info") if isinstance(js, dict) else None

    _phase = "list_models"
    models: list[str] = []
    if rt == "open-webui" and not key:
        out.append(_p("list_models", "skipped", "Open WebUI needs an API key for this (--api-key-env)"))
    else:
        path = "/api/tags" if rt == "ollama" else ("/api/models" if rt == "open-webui" else "/v1/models")
        st, js, err = http(base, path, None, to, key)
        if st == 200 and isinstance(js, dict):
            items = js.get("models") if rt == "ollama" else js.get("data")
            models = sorted(str(m.get("name") or m.get("id") or m.get("model") or "") for m in (items or []) if isinstance(m, dict))
            out.append(_p("list_models", "pass", f"{len(models)} model(s) listed", st, model_count=len(models)))
        else:
            out.append(_p("list_models", "fail", err or "unexpected response", st))

    _phase = "completion"
    model = spec.get("model") or next((m for m in models if "embed" not in m.lower()), None)
    if spec.get("no_completion"):
        out.append(_p("completion", "skipped", "not run (--no-completion)"))
    elif rt == "open-webui" and not key:
        out.append(_p("completion", "skipped", "Open WebUI needs an API key for this (--api-key-env)"))
    elif not model and rt in ("ollama", "open-webui", "vllm"):
        out.append(_p("completion", "skipped", "no model to use: none listed and --model not given"))
    else:
        if rt == "ollama":
            st, js, err = http(base, "/api/generate", {"model": model, "prompt": PROMPT, "stream": False,
                                                        "options": {"num_predict": 8, "temperature": 0}}, to, None)
            ok = st == 200 and isinstance(js, dict) and js.get("done") is not False and "error" not in js
        elif rt == "open-webui":
            st, js, err = http(base, "/api/chat/completions", {"model": model, "stream": False, "max_tokens": 8,
                                                               "messages": [{"role": "user", "content": PROMPT}]}, to, key)
            ok = st == 200 and isinstance(js, dict) and bool(js.get("choices"))
        else:
            st, js, err = http(base, "/v1/completions", {"model": model or "default", "prompt": PROMPT,
                                                         "max_tokens": 8, "temperature": 0}, to, key)
            ok = st == 200 and isinstance(js, dict) and bool(js.get("choices"))
        out.append(_p("completion", "pass" if ok else "fail", f"model {_mname(model)}" if ok else (err or "unexpected response"),
                      st, model=_mname(model)))

    _phase = "embedding"
    if spec.get("embedding"):
        emodel = spec.get("embed_model") or next((m for m in models if "embed" in m.lower()), None) or model
        if rt == "open-webui":
            out.append(_p("embedding", "skipped", "embedding probe is not built in for Open WebUI; use --smoke"))
        elif rt == "ollama":
            st, js, err = http(base, "/api/embed", {"model": emodel, "input": "unplugcheck"}, to, None)
            vec = ((js or {}).get("embeddings") or [[]])[0] if isinstance(js, dict) else []
            out.append(_p("embedding", "pass" if st == 200 and vec else "fail",
                          f"model {_mname(emodel)}, {len(vec)} dimensions" if vec else (err or "no vector returned"), st,
                          model=_mname(emodel)))
        else:
            st, js, err = http(base, "/v1/embeddings", {"model": emodel or "default", "input": "unplugcheck"}, to, key)
            data = (js or {}).get("data") if isinstance(js, dict) else None
            vec = (data[0] or {}).get("embedding") if data else None
            out.append(_p("embedding", "pass" if st == 200 and vec else "fail",
                          f"{len(vec)} dimensions" if vec else (err or "no vector returned"), st, model=_mname(emodel)))
    return out, version


# --------------------------------------------------------------------------- logs and smoke
def scan_log(path: str, limit: int = 20) -> tuple[list[str], list[str]]:
    lines, hosts = [], set()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if NET_ERROR.search(line):
                    hosts.update(_hosts(line))
                    clean = redact(line.strip())[:240]
                    if clean not in lines and len(lines) < limit:
                        lines.append(clean)
    except OSError:
        pass
    return lines, sorted(hosts)


def run_smoke(cmd: str, timeout: float, tmp: str) -> dict:
    global _phase
    _phase = "smoke"
    log = os.path.join(tmp, "smoke.log")
    with open(log, "wb") as fh:
        try:
            rc = subprocess.run(["/bin/sh", "-c", cmd], stdout=fh, stderr=subprocess.STDOUT, timeout=timeout,
                                stdin=subprocess.DEVNULL).returncode
            detail = f"exit status {rc}"
        except subprocess.TimeoutExpired:
            rc, detail = None, f"timed out after {timeout} s"
    lines, hosts = scan_log(log)
    return _p("smoke", "pass" if rc == 0 else "fail", detail, None, log_signs=lines, log_hosts=hosts)


def stop(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    for sig, wait in ((signal.SIGTERM, 10), (signal.SIGKILL, 5)):
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            pass
        try:
            proc.wait(wait)
            return
        except subprocess.TimeoutExpired:
            continue


# --------------------------------------------------------------------------- main
def main(spec: dict) -> dict:
    global _phase
    res: dict = {"network": spec["network"], "isolation": {}, "notes": [], "probes": [], "dns_queries": [],
                 "log_signs": [], "log_hosts": [], "version": None, "timings": {}}
    tmp = tempfile.mkdtemp(prefix="unplugcheck-drill-")
    iso = res["isolation"]
    if spec["network"] == "denied":
        if spec.get("setup_loopback"):
            err = loopback_up()
            if err:
                res["notes"].append(err)
        if spec.get("override_resolver"):
            err = override_resolver(tmp)
            if err:
                res["notes"].append(err)
        iso["interfaces"] = interfaces()
        iso["route_out"] = route_out_exists()
        if iso["route_out"]:
            res["aborted"] = "a route to the Internet exists inside the sandbox; the drill was not run"
            return res
        err = start_resolver() if spec.get("dns_log") else "logging resolver not requested"
        iso["dns_logged"] = err is None
        if err and spec.get("dns_log"):
            res["notes"].append(err)
    if spec.get("announce"):  # docker backend: the stack container is started only after this line
        _phase = "startup"
        sys.stdout.write("UNPLUGCHECK-DRILL-READY\n")
        sys.stdout.flush()

    proc = None
    t0 = time.monotonic()
    if spec.get("start"):
        _phase = "startup"
        log = open(os.path.join(tmp, "server.log"), "wb")
        env = {**os.environ, **(spec.get("env") or {})}
        try:
            proc = subprocess.Popen(spec["start"], stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                    env=env, start_new_session=True)
        except OSError as exc:
            res["probes"].append(_p("start", "fail", f"could not start: {exc}"))
            return res
    if spec.get("start") or spec.get("wait_ready"):
        _phase = "startup"
        ok, why = wait_ready(spec, proc)
        res["timings"]["ready_seconds"] = round(time.monotonic() - t0, 1)
        res["probes"].append(_p("start", "pass" if ok else "fail", "API ready" if ok else why))
    try:
        if not res["probes"] or res["probes"][-1]["status"] == "pass":
            probes, res["version"] = probe_all(spec)
            res["probes"].extend(probes)
            if spec.get("smoke"):
                res["probes"].append(run_smoke(spec["smoke"], spec["probe_timeout"], tmp))
            elif spec.get("external_smoke"):  # docker backend: the smoke command runs in the stack container
                _phase = "smoke"
                sys.stdout.write("UNPLUGCHECK-DRILL-SMOKE\n")
                sys.stdout.flush()
                line = sys.stdin.readline()
                try:
                    res["probes"].append(json.loads(line))
                except ValueError:
                    res["probes"].append(_p("smoke", "fail", "no smoke result received"))
    finally:
        _phase = "shutdown"
        if proc is not None:
            stop(proc)
    if proc is not None:
        lines, hosts = scan_log(os.path.join(tmp, "server.log"))
        res["log_signs"], res["log_hosts"] = lines, hosts
    time.sleep(0.2)
    with _dns_lock:
        seen = {(q["name"], q["type"], q["phase"]) for q in _dns}
    res["dns_queries"] = [{"name": n, "type": t, "phase": p} for n, t, p in sorted(seen)]
    res["timings"]["total_seconds"] = round(time.monotonic() - t0, 1)
    return res


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else "-"
    spec_in = json.loads(arg if arg.startswith("{") else open(arg, encoding="utf-8").read())
    result = main(spec_in)
    sys.stdout.write("\n" + "UNPLUGCHECK-DRILL-RESULT " + json.dumps(result, sort_keys=True) + "\n")
    sys.stdout.flush()
