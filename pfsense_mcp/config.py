"""Single-client configuration loader.

Each MCP server process targets exactly one pfSense firewall, isolating
sessions so an LLM cannot pivot across firewalls during a conversation.

Configuration resolution order:
1. ``CLIENT_CONFIG`` environment variable pointing to a YAML file.
2. ``PFSENSE_SSH_HOST`` environment variable (quick zero-YAML mode for a
   single firewall defined in ``~/.ssh/config``).
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, field_validator


class ServiceConfig(BaseModel):
    enabled: bool = False
    type: str = Field(default="")


class ClientConfig(BaseModel):
    name: str
    slug: str
    ssh_alias: str
    pfsense_version: str = Field(default="unknown")
    description: str = Field(default="")
    services: dict[str, ServiceConfig] = Field(default_factory=dict)

    @field_validator("ssh_alias")
    @classmethod
    def _validate_ssh_alias(cls, value: str) -> str:
        if not value or len(value) > 64 or not all(c.isalnum() or c in "-_." for c in value):
            raise ValueError(f"SSH alias inválido: {value!r}")
        if value.startswith("-"):
            raise ValueError(f"SSH alias não pode começar com '-': {value!r}")
        return value


class ClientConfigMissingError(RuntimeError):
    """Raised when no valid client configuration is available."""


@lru_cache(maxsize=1)
def load_client_config() -> ClientConfig:
    """Load the target firewall configuration from YAML or PFSENSE_SSH_HOST."""
    config_env = os.environ.get("CLIENT_CONFIG", "").strip()
    if config_env:
        path = Path(config_env)
        if not path.exists():
            raise ClientConfigMissingError(
                f"Arquivo CLIENT_CONFIG não encontrado em {path}. "
                "Copie clients/example.yaml e ajuste CLIENT_CONFIG."
            )
        with path.open("r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}

        if not isinstance(raw, dict) or not isinstance(raw.get("client"), dict):
            raise ClientConfigMissingError(
                f"Arquivo {path} inválido: esperada a chave raiz 'client:'."
            )

        client_raw = raw["client"]
        missing = [k for k in ("name", "slug", "ssh_alias") if not client_raw.get(k)]
        if missing:
            raise ClientConfigMissingError(
                f"Campos obrigatórios ausentes em 'client:' ({path}): {', '.join(missing)}"
            )

        services_raw = raw.get("services") or {}
        services: dict[str, ServiceConfig] = {}
        if isinstance(services_raw, dict):
            for svc_name, svc_body in services_raw.items():
                if isinstance(svc_body, dict):
                    services[svc_name] = ServiceConfig(**svc_body)

        return ClientConfig(
            name=str(client_raw["name"]),
            slug=str(client_raw["slug"]),
            ssh_alias=str(client_raw["ssh_alias"]),
            pfsense_version=str(client_raw.get("pfsense_version", "unknown")),
            description=str(client_raw.get("description", "")),
            services=services,
        )

    ssh_host = os.environ.get("PFSENSE_SSH_HOST", "").strip()
    if ssh_host:
        return ClientConfig(
            name=f"pfSense ({ssh_host})",
            slug=ssh_host,
            ssh_alias=ssh_host,
            pfsense_version="unknown",
            description="Configured via PFSENSE_SSH_HOST",
            services={"firewall": ServiceConfig(enabled=True, type="pfsense")},
        )

    raise ClientConfigMissingError(
        "Nenhuma configuração definida. Defina CLIENT_CONFIG=/caminho/cliente.yaml "
        "ou PFSENSE_SSH_HOST=<alias-em-ssh-config>."
    )


def reset_cache() -> None:
    """Clear the cached configuration (used in tests)."""
    load_client_config.cache_clear()
