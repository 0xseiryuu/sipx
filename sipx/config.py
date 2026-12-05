"""Configuration loading for SIPX.

Targets are **not hardcoded**: every command requires an explicit target from
CLI arguments, ``sipx.json`` or the interactive prompt.  A small
``sipx.example.json`` ships with the repo as a template.  Passwords are not
stored by default; use SIPX_PASSWORD, the accounts block or the interactive
prompt.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = ROOT / "sipx.json"

DEFAULTS: dict[str, Any] = {
    "lab": {
        "host": "",
        "port": 5060,
        "domain": "",
        "user": "",
    },
    "remote": {
        "ssh": "",
        "key": "",
        "iface": "any",
        "plink": r"C:\Program Files\PuTTY\plink.exe",
        "sudo": True,
    },
    "capture": {
        "bpf": "udp",
        "rtp": True,
        "save_dir": "captures",
    },
    "ui": {
        "color": True,
    },
    "accounts": {},
}


def _merge(base: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in (update or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


class Config:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else DEFAULT_CONFIG_PATH
        self.data: dict[str, Any] = copy.deepcopy(DEFAULTS)
        self.loaded_from: Path | None = None
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self.data = _merge(DEFAULTS, loaded)
                    self.loaded_from = self.path
            except (OSError, json.JSONDecodeError) as exc:
                raise RuntimeError(f"Cannot read config {self.path}: {exc}") from exc

    def section(self, name: str) -> dict[str, Any]:
        value = self.data.get(name, {})
        return value if isinstance(value, dict) else {}

    @property
    def lab(self) -> dict[str, Any]:
        return self.section("lab")

    @property
    def remote(self) -> dict[str, Any]:
        return self.section("remote")

    @property
    def capture(self) -> dict[str, Any]:
        return self.section("capture")

    @property
    def ui(self) -> dict[str, Any]:
        return self.section("ui")

    @property
    def host(self) -> str:
        return str(self.lab.get("host") or "")

    @property
    def port(self) -> int:
        try:
            return int(self.lab.get("port") or 5060)
        except (TypeError, ValueError):
            return 5060

    @property
    def domain(self) -> str:
        return str(self.lab.get("domain") or self.host)

    @property
    def user(self) -> str:
        return str(self.lab.get("user") or "")

    def resolve_path(self, value: str | None) -> str | None:
        if not value:
            return None
        path = Path(value)
        if not path.is_absolute():
            path = (self.path.parent / path).resolve()
        return str(path)

    @property
    def remote_key(self) -> str | None:
        return self.resolve_path(self.remote.get("key"))

    @property
    def plink(self) -> str | None:
        return self.resolve_path(self.remote.get("plink"))

    @property
    def remote_ssh(self) -> str:
        return str(self.remote.get("ssh") or "")

    @property
    def remote_iface(self) -> str:
        return str(self.remote.get("iface") or "any")

    @property
    def remote_sudo(self) -> bool:
        return bool(self.remote.get("sudo", True))

    def account(self, user: str | None = None) -> dict[str, Any]:
        accounts = self.data.get("accounts", {})
        if not isinstance(accounts, dict):
            return {}
        if user and user in accounts and isinstance(accounts[user], dict):
            return accounts[user]
        if not user:
            value = accounts.get(self.user)
            return value if isinstance(value, dict) else {}
        return {}

    def password_for(self, user: str | None = None) -> str | None:
        env = os.environ.get("SIPX_PASSWORD")
        if env:
            return env
        account = self.account(user or self.user)
        password = account.get("password")
        return str(password) if password else None

    def username_for(self, user: str | None = None) -> str:
        account = self.account(user or self.user)
        return str(account.get("username") or user or self.user)

    def save(self, path: str | Path | None = None) -> Path:
        target = Path(path) if path else self.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.data, ensure_ascii=False, indent=2) + "\n",
                         encoding="utf-8")
        return target

    def init_file(self, path: str | Path | None = None, *, overwrite: bool = False) -> Path:
        target = Path(path) if path else self.path
        if target.exists() and not overwrite:
            return target
        config = Config(path=target)
        config.data = copy.deepcopy(DEFAULTS)
        return config.save(target)

    def masked(self) -> dict[str, Any]:
        data = copy.deepcopy(self.data)
        accounts = data.get("accounts", {})
        if isinstance(accounts, dict):
            for account in accounts.values():
                if isinstance(account, dict) and account.get("password"):
                    account["password"] = "***"
        return data

    def summary(self) -> str:
        target = f"{self.host}:{self.port}" if self.host else "no target"
        domain = self.domain or "-"
        user = self.user or "-"
        remote = self.remote_ssh or "-"
        return (f"lab {target}  domain={domain}  user={user}  "
                f"remote={remote}  config={self.loaded_from or self.path}")
