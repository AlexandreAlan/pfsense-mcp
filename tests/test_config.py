"""Single-client configuration loader tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from pfsense_mcp import config


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("CLIENT_CONFIG", raising=False)
    monkeypatch.delenv("PFSENSE_SSH_HOST", raising=False)
    config.reset_cache()
    yield
    config.reset_cache()


def test_loads_client_yaml(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "acme.yaml"
    cfg.write_text(
        """
client:
  name: "Acme Corp"
  slug: "acme"
  ssh_alias: "pfsense-acme"
  pfsense_version: "CE 2.7.2"
  description: "Primary edge firewall"
services:
  firewall:
    enabled: true
    type: pfsense
  openvpn:
    enabled: true
    type: openvpn
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("CLIENT_CONFIG", str(cfg))
    loaded = config.load_client_config()
    assert loaded.name == "Acme Corp"
    assert loaded.slug == "acme"
    assert loaded.ssh_alias == "pfsense-acme"
    assert loaded.pfsense_version == "CE 2.7.2"
    assert loaded.services["firewall"].enabled is True
    assert loaded.services["openvpn"].type == "openvpn"


def test_fallback_to_ssh_host_env(monkeypatch):
    monkeypatch.setenv("PFSENSE_SSH_HOST", "pfsense-lab")
    loaded = config.load_client_config()
    assert loaded.slug == "pfsense-lab"
    assert loaded.ssh_alias == "pfsense-lab"
    assert loaded.services["firewall"].enabled is True


def test_missing_both_env_vars_raises():
    with pytest.raises(config.ClientConfigMissingError):
        config.load_client_config()


def test_missing_yaml_file_raises(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CLIENT_CONFIG", str(tmp_path / "does-not-exist.yaml"))
    with pytest.raises(config.ClientConfigMissingError):
        config.load_client_config()


def test_malformed_yaml_without_client_key_raises(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "bad.yaml"
    cfg.write_text("services: {}\n", encoding="utf-8")
    monkeypatch.setenv("CLIENT_CONFIG", str(cfg))
    with pytest.raises(config.ClientConfigMissingError):
        config.load_client_config()


def test_invalid_ssh_alias_rejected(monkeypatch):
    monkeypatch.setenv("PFSENSE_SSH_HOST", "-oProxyCommand=sh")
    with pytest.raises(ValueError):
        config.load_client_config()
