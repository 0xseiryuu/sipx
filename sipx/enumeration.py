"""SIP method and extension enumeration helpers.

Method enumeration first sends OPTIONS to learn the ``Allow`` list and then
probes each method without credentials and, when available, with Digest
credentials.  The comparison shows which methods are accepted without
authentication, which is the usual goal of this lab exercise.

Extension enumeration sends a probe to each extension and classifies the
response.  INVITE is the default because phones often ignore OPTIONS; SIPX
sends a CANCEL as soon as the extension rings so the call is not left up.
OPTIONS remains available with ``--method OPTIONS`` for a quiet scan that does
not ring or change a registration.

Both helpers send real SIP requests.  Use them only on systems you are
authorized to test.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Iterable, Sequence

from . import actions
from .sipmsg import SipMessage, parse_uri


DEFAULT_METHODS = (
    "OPTIONS", "REGISTER", "INVITE", "ACK", "BYE", "CANCEL",
    "MESSAGE", "INFO", "UPDATE", "PRACK", "SUBSCRIBE", "NOTIFY",
    "PUBLISH", "REFER",
)

# Methods that cannot start a call, change a registration, or deliver a
# message by themselves.
SAFE_METHODS = frozenset({
    "OPTIONS", "ACK", "BYE", "CANCEL", "INFO", "UPDATE", "PRACK", "NOTIFY",
})

# Methods that can have a visible side effect if the PBX accepts them.
SIDE_EFFECT_METHODS = frozenset({
    "REGISTER", "INVITE", "MESSAGE", "SUBSCRIBE", "PUBLISH", "REFER",
})

_EXT_SPLIT = re.compile(r"[\s,]+")


def parse_methods(value: str | None) -> list[str] | None:
    """Parse ``--methods`` (comma or space separated) into upper-case names."""
    if not value:
        return None
    result: list[str] = []
    for item in _EXT_SPLIT.split(value.strip()):
        method = item.strip().upper()
        if method and method not in result:
            result.append(method)
    return result or None


def parse_extensions(spec: str | None, start: int, end: int, *,
                     max_count: int = 1000) -> list[str]:
    """Return extensions from an explicit list/ranges or from ``start..end``."""
    values: list[str] = []
    if spec:
        for token in _EXT_SPLIT.split(spec.strip()):
            if not token:
                continue
            if "-" in token and not token.lower().startswith(("sip:", "sips:")):
                first, last = token.split("-", 1)
                try:
                    low, high = int(first), int(last)
                except ValueError as exc:
                    raise ValueError(f"invalid extension range: {token}") from exc
                if low > high:
                    low, high = high, low
                values.extend(str(number) for number in range(low, high + 1))
            else:
                values.append(token)
    else:
        if start < 0 or end < start:
            raise ValueError("--start must be >= 0 and --end must be >= --start")
        values = [str(number) for number in range(start, end + 1)]

    unique: list[str] = []
    for value in values:
        if value not in unique:
            unique.append(value)
    if len(unique) > max_count:
        raise ValueError(
            f"the selection has {len(unique)} extensions; the safety limit is "
            f"{max_count} (use --max to raise it)")
    return unique


def allow_methods(results: Iterable[actions.SendResult | None]) -> list[str]:
    """Collect method names from every ``Allow`` header in the responses."""
    methods: list[str] = []
    for result in results:
        if result is None:
            continue
        for response in result.responses:
            for value in response.get_all("Allow"):
                for item in value.split(","):
                    method = item.strip().upper()
                    if method and method not in methods:
                        methods.append(method)
    return methods


def result_status(result: actions.SendResult | None) -> str:
    if result is None:
        return "-"
    if result.note.startswith("error:"):
        return result.note
    final = result.final
    if final is None:
        return "timeout"
    return final.summary()


def _final_code(result: actions.SendResult | None) -> int | None:
    if result is None or result.note.startswith("error:"):
        return None
    final = result.final
    return final.status_code if final else None


def _needs_auth(result: actions.SendResult) -> bool:
    code = _final_code(result)
    return code is not None and not 200 <= code < 300


def _note_for_code(code: int | None) -> str:
    if code is None:
        return "timeout"
    if 200 <= code < 300:
        return "available"
    if code in (401, 407):
        return "auth required"
    if code == 403:
        return "forbidden"
    if code == 404:
        return "not found"
    if code in (480, 486, 600):
        return "offline/busy"
    if code == 405:
        return "method not allowed"
    if code == 487:
        return "no answer"
    if code == 488:
        return "not acceptable"
    if code >= 500:
        return "server error"
    return f"status {code}"


def _safe_send(**kwargs) -> actions.SendResult:
    method = str(kwargs.get("method", "?")).upper()
    try:
        return actions.send_generic(**kwargs)
    except Exception as exc:  # noqa: BLE001 - one failed probe must not stop the scan
        return actions.SendResult(method=method, request="", ok=False,
                                  note=f"error: {type(exc).__name__}: {exc}")


def _method_headers(method: str, target: str, domain: str) -> list[tuple[str, str]]:
    if method == "REGISTER":
        return [("Expires", "0")]
    if method == "SUBSCRIBE":
        return [("Event", "presence"), ("Expires", "0")]
    if method == "PUBLISH":
        return [("Event", "presence")]
    if method == "NOTIFY":
        return [("Event", "presence"), ("Subscription-State", "terminated")]
    if method == "REFER":
        refer_to = target if target.lower().startswith(("sip:", "sips:")) \
            else f"sip:{target}@{domain}"
        return [("Refer-To", refer_to)]
    return []


def _probe_method(*, method: str, host: str, port: int, domain: str,
                  user: str, target: str, credentials: actions.Credentials | None,
                  timeout: float, extra_headers: Sequence[tuple[str, str]],
                  user_agent: str) -> actions.SendResult:
    method = method.upper()
    if method == "OPTIONS":
        request_uri = f"sip:{domain}"
        to_uri_value = f"sip:{user}@{domain}"
    elif method == "REGISTER":
        request_uri = f"sip:{domain}"
        to_uri_value = f"sip:{target}@{domain}"
    elif target.lower().startswith(("sip:", "sips:")):
        request_uri = target
        to_uri_value = target
    else:
        request_uri = f"sip:{target}@{domain}"
        to_uri_value = request_uri

    body = "SIPX method enumeration probe" if method == "MESSAGE" else ""
    content_type = "text/plain" if method == "MESSAGE" else None
    return _safe_send(
        method=method, host=host, port=port, user=user, domain=domain,
        to_user=None, credentials=credentials, body=body,
        content_type=content_type, ruri=request_uri, to_uri=to_uri_value,
        timeout=timeout,
        extra_headers=list(extra_headers) + _method_headers(method, target, domain),
        user_agent_value=user_agent,
    )


@dataclass
class MethodProbe:
    method: str
    unauth: actions.SendResult
    auth: actions.SendResult | None = None
    advertised: bool = False

    @property
    def unauth_status(self) -> str:
        return result_status(self.unauth)

    @property
    def auth_status(self) -> str:
        return result_status(self.auth)

    @property
    def verdict(self) -> str:
        code = _final_code(self.unauth)
        if code is None:
            return "error" if self.unauth.note.startswith("error:") else "timeout"
        if 200 <= code < 300:
            return "NO AUTH"
        auth_code = _final_code(self.auth)
        if auth_code is not None and 200 <= auth_code < 300:
            return "auth ok"
        if code in (401, 407):
            if auth_code is None:
                return "auth required"
            if auth_code in (401, 407):
                return "auth rejected"
            return f"auth {auth_code}"
        if code == 403:
            return "forbidden"
        if code == 404:
            return "not found"
        if code == 405:
            return "method not allowed"
        if code == 501:
            return "not implemented"
        return f"status {code}"

    @property
    def no_auth(self) -> bool:
        code = _final_code(self.unauth)
        return bool(code and 200 <= code < 300)

    def to_dict(self) -> dict[str, object]:
        return {
            "method": self.method,
            "unauth": self.unauth_status,
            "auth": self.auth_status,
            "verdict": self.verdict,
            "advertised": self.advertised,
            "no_auth": self.no_auth,
        }


def probe_methods(*, host: str, port: int = 5060, domain: str | None = None,
                  user: str = "sipx", target: str | None = None,
                  credentials: actions.Credentials | None = None,
                  methods: Sequence[str] | None = None, safe_only: bool = False,
                  timeout: float = 3.0,
                  extra_headers: Sequence[tuple[str, str]] | None = None,
                  user_agent: str = "SIPX/1.0",
                  progress: Callable[[int, int, str], None] | None = None
                  ) -> tuple[list[MethodProbe], list[str]]:
    """Probe methods and return ``(probes, allow)``.

    OPTIONS is always sent first to discover the ``Allow`` list.  When
    ``methods`` is omitted, the union of ``Allow`` and :data:`DEFAULT_METHODS`
    is used.  A method that already succeeds without credentials is not sent
    again with credentials.
    """
    domain = domain or host
    target = target or user
    headers = list(extra_headers or [])
    allow: list[str] = []

    options_unauth = _probe_method(
        method="OPTIONS", host=host, port=port, domain=domain, user=user,
        target=target, credentials=None, timeout=timeout,
        extra_headers=headers, user_agent=user_agent)
    options_auth = None
    if credentials is not None and _needs_auth(options_unauth):
        options_auth = _probe_method(
            method="OPTIONS", host=host, port=port, domain=domain, user=user,
            target=target, credentials=credentials, timeout=timeout,
            extra_headers=headers, user_agent=user_agent)
    allow = allow_methods((options_unauth, options_auth))

    selected = list(methods) if methods else list(allow)
    if not methods:
        selected.extend(DEFAULT_METHODS)
    selected = [method.upper() for method in selected]
    if safe_only:
        selected = [method for method in selected if method in SAFE_METHODS]
    unique: list[str] = []
    for method in selected:
        if method not in unique:
            unique.append(method)
    if "OPTIONS" not in unique:
        unique.insert(0, "OPTIONS")

    probes: list[MethodProbe] = []
    total = len(unique)
    for index, method in enumerate(unique, 1):
        if method == "OPTIONS":
            probe = MethodProbe("OPTIONS", options_unauth, options_auth,
                                advertised="OPTIONS" in allow)
        else:
            unauth = _probe_method(
                method=method, host=host, port=port, domain=domain, user=user,
                target=target, credentials=None, timeout=timeout,
                extra_headers=headers, user_agent=user_agent)
            auth = None
            if credentials is not None and _needs_auth(unauth):
                auth = _probe_method(
                    method=method, host=host, port=port, domain=domain,
                    user=user, target=target, credentials=credentials,
                    timeout=timeout, extra_headers=headers,
                    user_agent=user_agent)
            probe = MethodProbe(method, unauth, auth, advertised=method in allow)
        probes.append(probe)
        if progress:
            progress(index, total, method)
    return probes, allow


@dataclass
class ExtensionProbe:
    extension: str
    result: actions.SendResult
    method: str = "OPTIONS"

    def _invite_responses(self) -> list[SipMessage]:
        """Responses that belong to the INVITE transaction, not CANCEL/BYE."""
        return [
            msg for msg in self.result.responses
            if msg.is_response and msg.cseq_method in (None, "INVITE")
        ]

    def _invite_outcome(self) -> tuple[str, str]:
        """Return ``(note, status summary)`` for an INVITE probe."""
        responses = self._invite_responses()
        for msg in responses:
            code = msg.status_code or 0
            if 200 <= code < 300:
                return "available", msg.summary()
        for msg in responses:
            code = msg.status_code or 0
            if 180 <= code < 200:
                return "ringing", msg.summary()
        finals = [msg for msg in responses if (msg.status_code or 0) >= 200]
        if finals:
            final = finals[-1]
            return _note_for_code(final.status_code), final.summary()
        if responses:
            # Only 100 Trying arrived; the CANCEL ended the transaction.
            return "no answer", responses[-1].summary()
        if self.result.note.startswith("error:"):
            return self.result.note, "-"
        return "timeout", "timeout"

    @property
    def status(self) -> str:
        if self.method == "INVITE":
            return self._invite_outcome()[1]
        return result_status(self.result)

    @property
    def note(self) -> str:
        if self.method == "INVITE":
            return self._invite_outcome()[0]
        code = _final_code(self.result)
        if code is None:
            return ("error" if self.result.note.startswith("error:")
                    else "timeout")
        return _note_for_code(code)

    @property
    def found(self) -> bool:
        return self.note in {"available", "auth required", "forbidden",
                             "offline/busy", "ringing", "not acceptable"}

    @property
    def allow(self) -> list[str]:
        return allow_methods((self.result,))

    def to_dict(self) -> dict[str, object]:
        return {
            "extension": self.extension,
            "method": self.method,
            "status": self.status,
            "note": self.note,
            "found": self.found,
            "allow": self.allow,
        }


def _probe_extension_invite(*, extension: str, host: str, port: int,
                            domain: str, user: str,
                            credentials: actions.Credentials | None,
                            timeout: float,
                            extra_headers: Sequence[tuple[str, str]],
                            user_agent: str,
                            ring_wait: float) -> ExtensionProbe:
    """Probe one extension with INVITE, then CANCEL as soon as it rings."""
    ext = extension
    if ext.lower().startswith(("sip:", "sips:")):
        parsed = parse_uri(ext)
        ext = (parsed.user if parsed else "") or extension
    try:
        result = actions.place_call(
            host=host, port=port, ext=ext, from_user=user, domain=domain,
            credentials=credentials, duration=0.0,
            cancel_after=max(0.2, ring_wait), cancel_drain=0.5,
            timeout=timeout, extra_headers=list(extra_headers),
            user_agent_value=user_agent,
        )
    except Exception as exc:  # noqa: BLE001 - one failed probe must not stop the scan
        result = actions.SendResult(
            method="INVITE", request="", ok=False,
            note=f"error: {type(exc).__name__}: {exc}")
    return ExtensionProbe(extension=extension, result=result, method="INVITE")


def _probe_extension(*, extension: str, host: str, port: int, domain: str,
                     user: str, credentials: actions.Credentials | None,
                     timeout: float,
                     extra_headers: Sequence[tuple[str, str]],
                     user_agent: str, method: str = "OPTIONS",
                     ring_wait: float = 2.0) -> ExtensionProbe:
    method = method.upper()
    if method == "INVITE":
        return _probe_extension_invite(
            extension=extension, host=host, port=port, domain=domain,
            user=user, credentials=credentials, timeout=timeout,
            extra_headers=extra_headers, user_agent=user_agent,
            ring_wait=ring_wait)
    if extension.lower().startswith(("sip:", "sips:")):
        request_uri = extension
    else:
        request_uri = f"sip:{extension}@{domain}"
    result = _safe_send(
        method="OPTIONS", host=host, port=port, user=user, domain=domain,
        to_user=None, credentials=credentials, ruri=request_uri,
        to_uri=request_uri, timeout=timeout, extra_headers=list(extra_headers),
        user_agent_value=user_agent,
    )
    return ExtensionProbe(extension=extension, result=result, method="OPTIONS")


def _extension_sort_key(value: str) -> tuple[int, int | str]:
    try:
        return (0, int(value))
    except ValueError:
        return (1, value)


def enumerate_extensions(*, host: str, port: int = 5060,
                         domain: str | None = None, user: str = "sipx",
                         extensions: Sequence[str],
                         credentials: actions.Credentials | None = None,
                         timeout: float = 1.5, concurrency: int = 4,
                         method: str = "INVITE", ring_wait: float = 2.0,
                         extra_headers: Sequence[tuple[str, str]] | None = None,
                         user_agent: str = "SIPX/1.0",
                         progress: Callable[[int, int, ExtensionProbe], None] | None = None
                         ) -> list[ExtensionProbe]:
    """Probe each extension with INVITE (default) or OPTIONS.

    INVITE probes send a CANCEL after ``ring_wait`` seconds so a ringing
    extension is not left with an active call.  OPTIONS is quiet but some
    phones ignore it or answer with an unhelpful 405.
    """
    method = method.upper()
    if method not in ("INVITE", "OPTIONS"):
        raise ValueError("method must be INVITE or OPTIONS")
    domain = domain or host
    headers = list(extra_headers or [])
    workers = max(1, min(int(concurrency), 32))
    results: list[ExtensionProbe] = []
    total = len(extensions)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(
                _probe_extension, extension=extension, host=host, port=port,
                domain=domain, user=user, credentials=credentials,
                timeout=timeout, extra_headers=headers,
                user_agent=user_agent, method=method,
                ring_wait=ring_wait): extension
            for extension in extensions
        }
        for done, future in enumerate(as_completed(futures), 1):
            probe = future.result()
            results.append(probe)
            if progress:
                progress(done, total, probe)
    results.sort(key=lambda probe: _extension_sort_key(probe.extension))
    return results
