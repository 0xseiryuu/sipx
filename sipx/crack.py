"""Offline dictionary cracking for Hashcat mode 11400 (``$sip$``) records.

The input is one or more ``$sip$`` lines produced by ``digest-leak``,
``hashcat --out``, ``hashcat --show``, or any compatible tool.  For every
candidate password the module recomputes the SIP Digest response and reports
the first match.  It never touches the network and does not need a target host.

The supported cases match Hashcat mode 11400: ``MD5`` and ``MD5-sess`` with no
``qop`` or ``qop=auth``.  A password is treated as the exact bytes on its
wordlist line; only the trailing ``\\r`` and ``\\n`` are removed.
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

HASHCAT_MODE = 11400

_FIELDS = 14
_MD5_HEX = re.compile(r"^[0-9a-fA-F]{32}$")


def _md5(data: bytes) -> str:
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


@dataclass
class SipHash:
    """The 14 fields of one Hashcat mode 11400 ``$sip$`` record."""

    server: str
    client: str
    username: str
    realm: str
    method: str
    uri_prefix: str
    uri_resource: str
    uri_suffix: str
    nonce: str
    cnonce: str
    nc: str
    qop: str
    algorithm: str
    response: str

    @property
    def uri(self) -> str:
        """Rebuild the digested URI from Hashcat's prefix/resource/suffix."""
        if self.uri_prefix:
            uri = f"{self.uri_prefix}:{self.uri_resource}"
            if self.uri_suffix:
                uri = f"{uri}:{self.uri_suffix}"
            return uri
        if self.uri_suffix:
            return f"{self.uri_resource}:{self.uri_suffix}"
        return self.uri_resource

    @property
    def salt(self) -> tuple[str, str]:
        return (self.username, self.realm)

    def to_dict(self) -> dict[str, object]:
        return {
            "server": self.server,
            "client": self.client,
            "username": self.username,
            "realm": self.realm,
            "method": self.method,
            "uri": self.uri,
            "nonce": self.nonce,
            "cnonce": self.cnonce,
            "nc": self.nc,
            "qop": self.qop,
            "algorithm": self.algorithm,
            "response": self.response,
        }


@dataclass
class LoadedHashes:
    """Hashes read from a literal line or from a file."""

    hashes: list[SipHash]
    source: str
    skipped: list[str] = field(default_factory=list)


@dataclass
class CrackResult:
    hash: SipHash
    password: str | None = None
    attempts: int = 0

    @property
    def found(self) -> bool:
        return self.password is not None


@dataclass
class CrackReport:
    results: list[CrackResult]
    candidates: int
    elapsed: float
    wordlist: str

    @property
    def cracked(self) -> int:
        return sum(1 for result in self.results if result.found)

    @property
    def rate(self) -> float:
        return self.candidates / self.elapsed if self.elapsed > 0 else 0.0


def parse_sip_hash(line: str) -> SipHash:
    """Parse one Hashcat mode 11400 line.

    ``hashcat --show`` appends ``:password`` to the last field; that suffix is
    ignored.  Extra ``*`` fields (for example from a password that contains the
    separator) are ignored as well.
    """
    text = line.strip()
    if not text:
        raise ValueError("empty $sip$ line")
    parts = text.split("*")
    if parts[0] != "$sip$":
        raise ValueError("not a Hashcat $sip$ line (expected a '$sip$' prefix)")
    values = parts[1:]
    if len(values) < _FIELDS:
        raise ValueError(
            f"expected {_FIELDS} fields after '$sip$', found {len(values)}")
    (server, client, username, realm, method, uri_prefix, uri_resource,
     uri_suffix, nonce, cnonce, nc, qop, algorithm, response) = \
        values[:_FIELDS]

    if ":" in response:
        response = response.split(":", 1)[0]

    normalized_algorithm = algorithm.strip()
    if normalized_algorithm.upper() == "MD5":
        normalized_algorithm = "MD5"
    elif normalized_algorithm.upper() == "MD5-SESS":
        normalized_algorithm = "MD5-sess"
    else:
        raise ValueError(
            f"algorithm {algorithm or '-'} is not supported "
            "(only MD5 and MD5-sess)")

    normalized_qop = qop.strip().lower()
    if normalized_qop not in ("", "auth"):
        raise ValueError(
            f"qop {qop or '-'} is not supported (only qop=auth or no qop)")

    required = {
        "username": username,
        "realm": realm,
        "method": method,
        "URI resource": uri_resource,
        "nonce": nonce,
        "response": response,
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        raise ValueError("missing " + ", ".join(missing))
    if not _MD5_HEX.fullmatch(response):
        raise ValueError("response is not a 32-character MD5 hex value")
    if normalized_qop == "auth" and (not nc or not cnonce):
        raise ValueError("qop=auth requires both nc and cnonce")

    return SipHash(
        server=server,
        client=client,
        username=username,
        realm=realm,
        method=method,
        uri_prefix=uri_prefix,
        uri_resource=uri_resource,
        uri_suffix=uri_suffix,
        nonce=nonce,
        cnonce=cnonce,
        nc=nc,
        qop=normalized_qop,
        algorithm=normalized_algorithm,
        response=response.lower(),
    )


def load_hashes(source: str) -> LoadedHashes:
    """Load hashes from a literal ``$sip$`` line or from a file."""
    text = (source or "").strip()
    if not text:
        raise ValueError("No $sip$ hash given.")
    if text.startswith("$sip$"):
        return LoadedHashes([parse_sip_hash(text)], "literal $sip$ hash")

    path = Path(text).expanduser()
    if not path.is_file():
        raise ValueError(f"Hash file not found: {path}")
    hashes: list[SipHash] = []
    skipped: list[str] = []
    for number, raw in enumerate(
            path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("$sip$"):
            skipped.append(f"line {number}: not a $sip$ record")
            continue
        try:
            hashes.append(parse_sip_hash(line))
        except ValueError as exc:
            skipped.append(f"line {number}: {exc}")
    if not hashes:
        raise ValueError(f"No valid $sip$ record found in {path}")
    return LoadedHashes(hashes, str(path), skipped)


def _password_text(raw: bytes) -> str:
    return raw.decode("utf-8", "backslashreplace")


def crack_hashes(
    hashes: list[SipHash],
    wordlist: str | Path,
    *,
    max_candidates: int | None = None,
    progress: Callable[[int, float], None] | None = None,
    progress_interval: int = 100_000,
) -> CrackReport:
    """Try every wordlist candidate against every hash.

    Hashes that share ``username:realm`` reuse one HA1 calculation per
    candidate, mirroring Hashcat's salt grouping.  ``max_candidates`` stops
    after that many non-empty lines, including a partial final line.
    """
    if not hashes:
        raise ValueError("No $sip$ hash to crack.")
    path = Path(wordlist).expanduser()
    if not path.is_file():
        raise ValueError(f"Wordlist not found: {path}")
    if max_candidates is not None and max_candidates < 1:
        raise ValueError("--max-candidates must be a positive number.")
    if progress_interval < 1:
        progress_interval = 1

    results = [CrackResult(digest) for digest in hashes]
    response_tails: list[str] = []
    session_tails: list[str] = []
    for digest in hashes:
        ha2 = _md5(f"{digest.method}:{digest.uri}".encode("utf-8"))
        if digest.qop:
            response_tails.append(
                f":{digest.nonce}:{digest.nc}:{digest.cnonce}:"
                f"{digest.qop}:{ha2}")
        else:
            response_tails.append(f":{digest.nonce}:{ha2}")
        session_tails.append(f":{digest.nonce}:{digest.cnonce}")

    groups: list[tuple[bytes, list[int]]] = []
    by_salt: dict[tuple[str, str], list[int]] = {}
    for index, digest in enumerate(hashes):
        by_salt.setdefault(digest.salt, []).append(index)
    for (username, realm), indexes in by_salt.items():
        groups.append((f"{username}:{realm}:".encode("utf-8"), indexes))

    tried = 0
    started = time.monotonic()
    with path.open("rb") as handle:
        for raw in handle:
            password = raw.rstrip(b"\r\n")
            if not password:
                continue
            tried += 1
            for prefix, indexes in groups:
                if not indexes:
                    continue
                ha1 = _md5(prefix + password)
                found: list[int] = []
                for index in indexes:
                    digest = hashes[index]
                    if digest.algorithm == "MD5-sess":
                        a1 = _md5((ha1 + session_tails[index]).encode("utf-8"))
                    else:
                        a1 = ha1
                    response = _md5(
                        (a1 + response_tails[index]).encode("utf-8"))
                    if response == digest.response:
                        results[index].password = _password_text(password)
                        results[index].attempts = tried
                        found.append(index)
                for index in found:
                    indexes.remove(index)
            if all(not indexes for _prefix, indexes in groups):
                break
            if max_candidates is not None and tried >= max_candidates:
                break
            if progress is not None and tried % progress_interval == 0:
                progress(tried, time.monotonic() - started)

    elapsed = time.monotonic() - started
    for result in results:
        if result.password is None:
            result.attempts = tried
    return CrackReport(
        results=results,
        candidates=tried,
        elapsed=elapsed,
        wordlist=str(path),
    )
