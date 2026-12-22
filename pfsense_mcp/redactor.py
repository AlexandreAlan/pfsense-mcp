"""Secret redaction for pfSense XML configuration exports and package configs.

Two complementary redaction layers:

1. **Tag-based XML scrubbing:** pfSense's ``/cf/conf/config.xml`` stores
   private keys, IPsec PSKs, password hashes, XMLRPC sync passwords, and
   RADIUS/LDAP/DDNS secrets in known XML elements.
2. **Value-based pattern scrubbing:** operators frequently store tokens,
   passwords, PEM keys, or ``user:pass@host`` URLs outside standard secret
   tags — inside rule ``<descr>`` fields, tunnel notes, or inline custom
   configs (HAProxy, FreeRADIUS, Squid). Value-based patterns catch these
   even when the tag name itself is benign.
"""

from __future__ import annotations

import re

REDACTED_PLACEHOLDER = "[REDACTED]"
REDACTED_PRIVATE_KEY = "[REDACTED_PRIVATE_KEY]"
REDACTED_JWT = "[REDACTED_JWT]"
REDACTED_TOKEN = "[REDACTED_TOKEN]"

# Tag names in pfSense config.xml known to contain secrets, private keys, or credentials.
SENSITIVE_XML_TAGS: frozenset[str] = frozenset(
    {
        "prv",              # TLS / CA / OpenVPN / Cert private keys (base64 PEM)
        "tls",              # OpenVPN static TLS key
        "pre-shared-key",   # IPsec PSK
        "presharedkey",     # WireGuard / IPsec PSK
        "privatekey",       # WireGuard private key
        "wg_privatekey",    # WireGuard package private key variant
        "sharedkey",        # OpenVPN shared key
        "bcrypt-hash",      # Local user password hash
        "md5-hash",         # Legacy password hash
        "nt-hash",          # MS-CHAPv2 / Samba NT hash
        "password",         # PPPoE, DDNS, SMTP, proxy, gateway, XMLRPC sync, etc.
        "passwordfld",      # pfSense GUI password fields
        "syncpassword",     # HA / CARP XMLRPC sync password
        "ha_password",      # HA sync password variant
        "auth_pass",        # OpenVPN / captive portal / LDAP auth password
        "authpass",         # Auth password variant
        "proxy_pass",       # Upstream proxy password
        "smtp_pass",        # Notification SMTP password
        "bindpw",           # LDAP bind password
        "ldap_bindpw",      # LDAP bind password
        "radius_secret",    # RADIUS shared secret
        "client_secret",    # OAuth / RADIUS / SSO client secret
        "secret",           # Generic shared secrets (RADIUS, CARP, TOTP, etc.)
        "apikey",           # Third-party API keys (DDNS, Cloudflare, Acme, etc.)
        "api_key",
        "telegram_api",     # Notification bot token
        "pushover_apikey",  # Notification API key
        "token",            # OAuth / API tokens
        "passphrase",       # Key passphrases
        "snmpcommunity",    # SNMP community string
        "rocommunity",      # SNMP read-only community
        "rwcommunity",      # SNMP read-write community
        "trapstring",       # SNMP trap community
        "sshkey",           # SSH key blobs if sensitive
    }
)

_TAG_ALTERNATION = "|".join(
    sorted((re.escape(t) for t in SENSITIVE_XML_TAGS), key=len, reverse=True)
)
_SENSITIVE_TAG_RE = re.compile(
    rf"(<(?:{_TAG_ALTERNATION})\b[^>]*>)(.*?)(</(?:{_TAG_ALTERNATION})>)",
    re.IGNORECASE | re.DOTALL,
)
_UNCLOSED_SENSITIVE_TAG_RE = re.compile(
    rf"(<(?:{_TAG_ALTERNATION})\b[^>]*>)([^<]+)$",
    re.IGNORECASE | re.DOTALL,
)

# --- Value-based freeform secret patterns (descriptions, notes, package scripts) ---

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
)
_AUTH_HEADER_RE = re.compile(
    r"(Authorization\s*:\s*(?:Bearer|Basic)\s+)([^\s<>\"';,]+)",
    re.IGNORECASE,
)
_BEARER_TOKEN_RE = re.compile(
    r"\b(Bearer\s+)([A-Za-z0-9._~+/=-]{16,})",
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:"
    r"gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|AKIA[0-9A-Z]{16}"
    r")\b"
)
_URL_CREDS_RE = re.compile(
    r"(\b(?:https?|ftp|postgres(?:ql)?|mysql|redis|ldaps?)://[^:\s/@<>\"']+:)([^@\s/<>\"']+)(@)",
    re.IGNORECASE,
)
_KV_SECRET_RE = re.compile(
    r"\b((?:pass(?:word|wd|phrase)?|senha|secret|shared[_-]?secret|psk|"
    r"pre[_-]?shared[_-]?key|api[_-]?key|access[_-]?token|auth[_-]?token|"
    r"bindpw|private[_-]?key|webhook[_-]?secret|client[_-]?secret)"
    r"\s*[:=]\s*[\"']?)([^\s\"'<>,;]{4,})([\"']?)",
    re.IGNORECASE,
)

_ALREADY_REDACTED = frozenset(
    {REDACTED_PLACEHOLDER, REDACTED_PRIVATE_KEY, REDACTED_JWT, REDACTED_TOKEN}
)


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def redact_text_secrets(text: str) -> tuple[str, int]:
    """Scrub secret-looking values from arbitrary text (descriptions, notes, configs).

    Preserves XML tags and surrounding syntax; never consumes ``<`` or ``>``.
    Returns ``(scrubbed_text, redaction_count)``.
    """
    count = 0

    def _sub_simple(pattern: re.Pattern[str], replacement: str, buf: str) -> str:
        nonlocal count

        def _cb(match: re.Match[str]) -> str:
            nonlocal count
            if match.group(0) in _ALREADY_REDACTED:
                return match.group(0)
            count += 1
            return replacement

        return pattern.sub(_cb, buf)

    scrubbed = _sub_simple(_PEM_KEY_RE, REDACTED_PRIVATE_KEY, text)

    def _sub_group2(pattern: re.Pattern[str], buf: str) -> str:
        nonlocal count

        def _cb(match: re.Match[str]) -> str:
            nonlocal count
            val = match.group(2)
            if val in _ALREADY_REDACTED:
                return match.group(0)
            count += 1
            suffix = match.group(3) if match.lastindex and match.lastindex >= 3 else ""
            return f"{match.group(1)}{REDACTED_PLACEHOLDER}{suffix}"

        return pattern.sub(_cb, buf)

    scrubbed = _sub_group2(_AUTH_HEADER_RE, scrubbed)
    scrubbed = _sub_group2(_BEARER_TOKEN_RE, scrubbed)
    scrubbed = _sub_simple(_JWT_RE, REDACTED_JWT, scrubbed)
    scrubbed = _sub_simple(_KNOWN_TOKEN_RE, REDACTED_TOKEN, scrubbed)
    scrubbed = _sub_group2(_URL_CREDS_RE, scrubbed)
    scrubbed = _sub_group2(_KV_SECRET_RE, scrubbed)

    return scrubbed, count


def redact_xml_element(root) -> int:
    """In-place redaction of sensitive XML tags and freeform secret values on a tree.

    Returns the number of redacted elements/values.
    """
    redacted_count = 0
    for elem in root.iter():
        if not isinstance(elem.tag, str):
            continue
        if _strip_ns(elem.tag) in SENSITIVE_XML_TAGS:
            text = (elem.text or "").strip()
            has_content = (bool(text) and text not in _ALREADY_REDACTED) or len(elem) > 0
            if has_content:
                elem.clear()
                elem.text = REDACTED_PLACEHOLDER
                redacted_count += 1
        elif elem.text:
            scrubbed, n = redact_text_secrets(elem.text)
            if n:
                elem.text = scrubbed
                redacted_count += n
    return redacted_count


def redact_config_xml(xml_text: str) -> tuple[str, int]:
    """Scrub sensitive XML tags AND freeform secret values from ``config.xml`` text.

    Works reliably even when raw XML output was truncated at
    ``PFSENSE_MCP_MAX_BYTES`` (including unclosed tags at EOF).
    Returns ``(redacted_xml, count)``.
    """
    count = 0

    def _replace_closed(match: re.Match[str]) -> str:
        nonlocal count
        opening, body, closing = match.group(1), match.group(2), match.group(3)
        stripped = body.strip()
        if not stripped or stripped in _ALREADY_REDACTED:
            return match.group(0)
        count += 1
        return f"{opening}{REDACTED_PLACEHOLDER}{closing}"

    scrubbed = _SENSITIVE_TAG_RE.sub(_replace_closed, xml_text)

    def _replace_unclosed(match: re.Match[str]) -> str:
        nonlocal count
        opening, body = match.group(1), match.group(2)
        stripped = body.strip()
        if not stripped or stripped in _ALREADY_REDACTED:
            return match.group(0)
        count += 1
        return f"{opening}{REDACTED_PLACEHOLDER}"

    scrubbed = _UNCLOSED_SENSITIVE_TAG_RE.sub(_replace_unclosed, scrubbed)
    scrubbed, freeform_count = redact_text_secrets(scrubbed)
    return scrubbed, count + freeform_count
