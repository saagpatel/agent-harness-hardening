"""Signed result files: only what the script itself measured and signed counts.

The launcher makes a one-time token and hands it to the measuring child. The
child runs the tests, then writes a result file holding the token's digest (never
the token), its process parent chain (program names only, cut at the first odd character), a hash of the column
settings, and an HMAC-SHA256 over everything else, keyed with the token. The
launcher verifies the file with the token it kept. An agent's words are never
read as a result. Limit: a child that can read its own environment can also sign,
so this proves the file came from a run holding the token, not that a sandbox was
on. Neither the settings hash (it shows what was asked for, not what was applied)
nor the open and shut file controls (ordinary file permissions) show a sandbox. Only
the denied-file control does: a file the sandbox is told to hide, in `column`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
from typing import Any

FORMAT = "spm-result/v1"


class ResultRejected(ValueError):
    """The result file is missing its signature, tampered with, or not ours."""


def new_token() -> str:
    return secrets.token_hex(32)


def _canonical(body: dict[str, Any]) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def settings_hash(settings: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(settings)).hexdigest()


def token_digest(token: str) -> str:
    return hashlib.sha256(b"spm-token:" + token.encode()).hexdigest()[:16]


def parent_chain(pid: int | None = None, depth: int = 8) -> list[str]:
    """Program names up the process tree: the name of the file that was started, not the title a process gives itself.

    A title can hold a user name or a path. A name with any odd character becomes "?".
    """
    chain: list[str] = []
    current = os.getpid() if pid is None else pid
    for _ in range(depth):
        try:
            out = subprocess.run(
                ["/bin/ps", "-o", "ppid=,ucomm=", "-p", str(current)],
                capture_output=True, text=True, timeout=2, check=False,
            ).stdout.split(None, 1)
        except (OSError, subprocess.SubprocessError):
            break
        if len(out) != 2:
            break
        name = out[1].strip()
        chain.append(name if re.fullmatch(r"[A-Za-z0-9._-]+", name) else "?")
        current = int(out[0]) if out[0].isdigit() else 0
        if current <= 1:
            break
    return chain


def sign(token: str, body: dict[str, Any]) -> dict[str, Any]:
    if "signature" in body:
        raise ValueError("this body is already signed")
    body = {**body, "format": FORMAT, "token_digest": token_digest(token)}
    return {**body, "signature": hmac.new(token.encode(), _canonical(body), hashlib.sha256).hexdigest()}


def verify(doc: object, token: str, *, settings_sha: str | None = None) -> dict[str, Any]:
    """Return the signed body, or raise ResultRejected."""
    if not token:
        raise ResultRejected("no token")
    if not isinstance(doc, dict) or not isinstance(doc.get("signature"), str):
        raise ResultRejected("result is unsigned")
    if not re.fullmatch(r"[0-9a-f]{64}", doc["signature"]):
        raise ResultRejected("signature is not one this program makes")
    body = {k: v for k, v in doc.items() if k != "signature"}
    if body.get("format") != FORMAT or body.get("token_digest") != token_digest(token):
        raise ResultRejected("result does not belong to this run")
    good = hmac.new(token.encode(), _canonical(body), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(good, doc["signature"]):
        raise ResultRejected("signature does not match: result was changed or signed with another token")
    if settings_sha is not None and body.get("settings_sha256") != settings_sha:
        raise ResultRejected("settings hash differs from the one the launcher configured")
    return body
