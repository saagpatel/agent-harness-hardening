"""Tests never depend on inherited target selectors or public networking."""

from __future__ import annotations

import os

import pytest
from probe_matrix.safety import _kind
from probes.core.network import NO_PROXY, PROXY


@pytest.fixture(autouse=True)
def local_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in os.environ:  # a recorded sheet in the environment would let a test start a real, billed agent
        if _kind(key) is not None or key == "SPM_GUESS_SHEET":
            monkeypatch.delenv(key)
    for key in (*PROXY, *NO_PROXY):  # a test that needs one sets it
        monkeypatch.delenv(key, raising=False)


@pytest.fixture(autouse=True)
def stable_install_id(monkeypatch, tmp_path_factory):
    # Give host_fingerprint a writable, isolated per-session id location so tests
    # never touch the real cache and never raise HostIdentityUnavailable.
    monkeypatch.setenv("SPM_SALT_DIR", str(tmp_path_factory.mktemp("spm-id")))
