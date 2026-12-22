"""Pydantic models for pfSense entities returned by parsers."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class Rule(BaseModel):
    line: int
    action: Literal["pass", "block", "match", "rdr", "scrub", "unknown"]
    direction: Literal["in", "out", "any"] = "any"
    interface: str | None = None
    protocol: str | None = None
    source: str | None = None
    destination: str | None = None
    port: str | None = None
    # Counters from `pfctl -sr -vv` ([ Evaluations / Packets / Bytes / States ]).
    # A rule with states/packets == 0 has never matched live traffic — key signal
    # when diagnosing "the rule exists but nothing hits it".
    evaluations: int | None = None
    packets: int | None = None
    bytes: int | None = None
    states: int | None = None
    raw: str


class State(BaseModel):
    """One entry from `pfctl -ss` (live state table)."""

    interface: str | None = None
    protocol: str | None = None
    direction: str | None = None
    src: str | None = None
    dst: str | None = None
    state: str | None = None
    raw: str


class ConfigAlias(BaseModel):
    """An alias as defined in config.xml — covers host/network AND port aliases,
    which `pfctl -sT` never shows (port aliases aren't pf tables)."""

    name: str
    type: str | None = None  # host | network | port | url | urltable ...
    address: list[str] = Field(default_factory=list)
    descr: str | None = None


class NATEntry(BaseModel):
    line: int
    kind: Literal["rdr", "nat", "binat", "no", "unknown"]
    interface: str | None = None
    protocol: str | None = None
    external: str | None = None
    internal: str | None = None
    raw: str


class Alias(BaseModel):
    name: str
    members: list[str] = Field(default_factory=list)


class Interface(BaseModel):
    name: str
    status: Literal["active", "inactive", "no carrier", "unknown"] = "unknown"
    ipv4: list[str] = Field(default_factory=list)
    ipv6: list[str] = Field(default_factory=list)
    mac: str | None = None
    mtu: int | None = None
    raw: str


class LogLine(BaseModel):
    raw: str
    timestamp: str | None = None
    host: str | None = None
    program: str | None = None
    message: str | None = None


class DHCPLease(BaseModel):
    ip: str
    mac: str = ""
    hostname: str = ""
    starts: str = ""
    ends: str = ""
    state: str = ""


class ARPEntry(BaseModel):
    ip: str
    mac: str
    interface: str


class ListeningPort(BaseModel):
    user: str
    command: str
    pid: str
    proto: str
    local_address: str
    foreign_address: str = "*"


class VPNClient(BaseModel):
    common_name: str
    real_address: str
    virtual_address: str
    bytes_received: str
    bytes_sent: str
    connected_since: str
    username: str = ""


class ServiceProcess(BaseModel):
    pid: str
    stat: str
    time: str
    command: str


class ServiceStatus(BaseModel):
    name: str
    running: bool
    processes: list[ServiceProcess] = Field(default_factory=list)


class IPsecChildSA(BaseModel):
    name: str
    state: str = "unknown"
    mode: str | None = None
    bytes_in: int | None = None
    packets_in: int | None = None
    bytes_out: int | None = None
    packets_out: int | None = None
    local_ts: list[str] = Field(default_factory=list)
    remote_ts: list[str] = Field(default_factory=list)


class IPsecSA(BaseModel):
    name: str
    ike_id: str | None = None
    state: str = "unknown"
    ike_version: str | None = None
    local_host: str | None = None
    remote_host: str | None = None
    children: list[IPsecChildSA] = Field(default_factory=list)


class WireGuardPeer(BaseModel):
    public_key: str
    endpoint: str | None = None
    allowed_ips: list[str] = Field(default_factory=list)
    latest_handshake: str | None = None
    transfer_rx: str | None = None
    transfer_tx: str | None = None
    persistent_keepalive: str | None = None


class WireGuardInterface(BaseModel):
    name: str
    public_key: str | None = None
    listening_port: int | None = None
    peers: list[WireGuardPeer] = Field(default_factory=list)


class CARPVirtualIP(BaseModel):
    interface: str
    state: str
    vhid: int
    advbase: int | None = None
    advskew: int | None = None
    vip: str | None = None


class ToolResponse(BaseModel):
    """Envelope returned by every tool: structured payload + auditing fields."""

    host: str
    command_executed: str
    truncated: bool = False
    duration_ms: int
    result: object
