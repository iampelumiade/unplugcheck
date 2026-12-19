"""Read-only access to the host being assessed.

Every path is resolved under ``root`` so that tests (and container use with the
host filesystem mounted read-only) work the same way as a scan of ``/``.
Nothing in this module writes to the host or opens a network connection.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from unplugcheck.readfiles import open_regular

MAX_TEXT_BYTES = 2 * 1024 * 1024


@dataclass
class Process:
    pid: str
    argv: list[str]
    env: dict[str, str] | None  # None when the environment is not readable

    @property
    def exe(self) -> str:
        return os.path.basename(self.argv[0]) if self.argv else ""

    @property
    def cmdline(self) -> str:
        return " ".join(self.argv)


@dataclass
class HostContext:
    root: Path = Path("/")
    homes: list[Path] | None = None
    include_proc: bool = True
    hash_models: bool = True
    extra_model_dirs: list[Path] = field(default_factory=list)
    config_files: list[Path] = field(default_factory=list)
    unreadable: set[str] = field(default_factory=set)
    docker: bool = True
    imports: list[str] = field(default_factory=list)  # "kind:path" or "path" (see unplugcheck.importers)
    drills: list[str] = field(default_factory=list)  # unplugcheck drill reports (JSON) to merge
    docker_runner: Callable[[list[str]], str] | None = None  # tests inject a fake 'docker' here

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        if self.homes is None:
            self.homes = self._discover_homes()

    # ----- paths -------------------------------------------------------
    def p(self, path: str | Path) -> Path:
        """Map an absolute host path to a path under root."""
        path = str(path)
        return self.root / path.lstrip("/")

    def display(self, path: Path) -> str:
        """Host-absolute path for reports, with home directories shown as ~user."""
        try:
            rel = "/" + str(Path(path).relative_to(self.root)).lstrip("/")
        except ValueError:
            rel = str(path)
        parts = rel.split("/")
        if len(parts) > 2 and parts[1] == "home":
            return "~" + parts[2] + ("/" + "/".join(parts[3:]) if len(parts) > 3 else "")
        if len(parts) > 1 and parts[1] == "root":
            return "~root" + ("/" + "/".join(parts[2:]) if len(parts) > 2 else "")
        return rel

    def _discover_homes(self) -> list[Path]:
        homes: list[Path] = []
        base = self.p("/home")
        try:
            homes += sorted(p for p in base.iterdir() if p.is_dir())
        except OSError:
            pass
        root_home = self.p("/root")
        try:
            if root_home.is_dir() and os.access(root_home, os.R_OK | os.X_OK):
                homes.append(root_home)
        except OSError:
            pass
        return homes

    def home_paths(self, rel: str) -> list[Path]:
        return [h / rel for h in (self.homes or [])]

    # ----- reading -----------------------------------------------------
    def read_text(self, path: Path) -> str | None:
        try:
            with open_regular(path) as fh:
                data = fh.read(MAX_TEXT_BYTES)
            return data.decode("utf-8", errors="replace")
        except FileNotFoundError:
            return None
        except (PermissionError, IsADirectoryError, OSError):
            self.unreadable.add(self.display(path))
            return None

    def exists(self, path: Path) -> bool:
        try:
            return path.exists()
        except PermissionError:
            self.unreadable.add(self.display(path))
            return False
        except OSError:
            return False

    def is_file(self, path: Path) -> bool:
        try:
            return path.is_file()
        except PermissionError:
            self.unreadable.add(self.display(path))
            return False
        except OSError:
            return False

    def walk_error(self, exc: OSError) -> None:
        """os.walk onerror hook: note unreadable directories instead of failing or hiding them."""
        if isinstance(exc, PermissionError) and exc.filename:
            self.unreadable.add(self.display(Path(exc.filename)))

    def glob(self, directory: Path, pattern: str) -> list[Path]:
        try:
            return sorted(directory.glob(pattern))
        except OSError:
            return []

    # ----- processes ---------------------------------------------------
    def processes(self) -> list[Process]:
        if not self.include_proc:
            return []
        out: list[Process] = []
        proc = self.p("/proc")
        try:
            entries = [e for e in proc.iterdir() if e.name.isdigit()]
        except OSError:
            return []
        for entry in sorted(entries, key=lambda e: int(e.name)):
            try:
                raw = (entry / "cmdline").read_bytes()
            except OSError:
                continue
            argv = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
            if not argv:
                continue
            env: dict[str, str] | None
            try:
                env_raw = (entry / "environ").read_bytes()
                env = {}
                for item in env_raw.split(b"\0"):
                    if b"=" in item:
                        k, v = item.split(b"=", 1)
                        env[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
            except OSError:
                env = None
            out.append(Process(pid=entry.name, argv=argv, env=env))
        return out
