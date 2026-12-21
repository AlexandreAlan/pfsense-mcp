"""Secret redaction for pfSense XML configuration exports.

pfSense's ``/cf/conf/config.xml`` stores private keys, IPsec pre-shared keys,
password hashes, RADIUS/LDAP/DDNS secrets, and OpenVPN TLS keys in plaintext
or base64. Before returning any slice (or full dump) of ``config.xml`` to an
LLM, sensitive element values are scrubbed to ``[REDACTED]``.
"""

from __future__ import annotations

import re

REDACTED_PLACEHOLDER = "[REDACTED]"

# Tag names in pfSense config.xml known to contain secrets, private keys, or credentials.
SENSITIVE_XML_TAGS: frozenset[str] = frozenset(
    {
        "prv",              # TLS / CA / OpenVPN / Cert private keys (base64 PEM)
        "tls",              # OpenVPN static TLS key
        "pre-shared-key",   # IPsec PSK
        "presharedkey",     # WireGuard / IPsec PSK
        "privatekey",       # WireGuard private key
        "sharedkey",        # OpenVPN shared key
        "bcrypt-hash",      # Local user password hash
        "md5-hash",         # Legacy password hash
        "nt-hash",          # MS-CHAPv2 / Samba NT hash
        "password",         # PPPoE, DDNS, SMTP, proxy, gateway, etc.
        "passwordfld",      # pfSense GUI password fields
        "auth_pass",        # OpenVPN / captive portal / LDAP auth password
        "ldap_bindpw",      # LDAP bind password
        "radius_secret",    # RADIUS shared secret
        "secret",           # Generic shared secrets (RADIUS, CARP, TOTP, etc.)
        "apikey",           # Third-party API keys (DDNS, Cloudflare, Acme, etc.)
        "api_key",
        "token",            # OAuth / API tokens
        "passphrase",       # Key passphrases
        "snmpcommunity",    # SNMP community string
        "rocommunity",      # SNMP read-only community
        "rwcommunity",      # SNMP read-write community
        "trapstring",       # SNMP trap community
        "sshkey",           # SSH private/authorized key blobs if sensitive
    }
)

# Regex fallback for truncated/malformed XML fragments that fail XML parsing.
_TAG_ALTERNATION = "|".join(
    sorted((re.escape(t) for t in SENSITIVE_XML_TAGS), key=len, reverse=True)
)
_SENSITIVE_TAG_RE = re.compile(
    rf"(<(?:{_TAG_ALTERNATION})\b[^>]*>)(.*?)(</(?:{_TAG_ALTERNATION})>)",
    re.IGNORECASE | re.DOTALL,
)
# Also scrub unclosed sensitive tags at the end of a truncated XML buffer.
_UNCLOSED_SENSITIVE_TAG_RE = re.compile(
    rf"(<(?:{_TAG_ALTERNATION})\b[^>]*>)([^<]+)$",
    re.IGNORECASE | re.DOTALL,
)


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def redact_xml_element(root) -> int:
    """In-place redaction of sensitive XML tags on an ElementTree / lxml root.

    Returns the number of redacted elements.
    """
    redacted_count = 0
    for elem in root.iter():
        if not isinstance(elem.tag, str):
            continue
        if _strip_ns(elem.tag) in SENSITIVE_XML_TAGS:
            text = (elem.text or "").strip()
            has_content = (bool(text) and text != REDACTED_PLACEHOLDER) or len(elem) > 0
            if has_content:
                elem.clear()
                elem.text = REDACTED_PLACEHOLDER
                redacted_count += 1
    return redacted_count


def redact_config_xml(xml_text: str) -> tuple[str, int]:
    """Scrub sensitive XML tags from raw ``config.xml`` text.

    Uses regex scrubbing so it works reliably even when the raw XML output was
    truncated at ``PFSENSE_MCP_MAX_BYTES`` (including half-written tags at EOF).
    Returns ``(redacted_xml, count)``.
    """
    count = 0

    def _replace_closed(match: re.Match[str]) -> str:
        nonlocal count
        opening, body, closing = match.group(1), match.group(2), match.group(3)
        if not body.strip():
            return match.group(0)
        count += 1
        return f"{opening}{REDACTED_PLACEHOLDER}{closing}"

    scrubbed = _SENSITIVE_TAG_RE.sub(_replace_closed, xml_text)

    def _replace_unclosed(match: re.Match[str]) -> str:
        nonlocal count
        opening, body = match.group(1), match.group(2)
        if not body.strip():
            return match.group(0)
        count += 1
        return f"{opening}{REDACTED_PLACEHOLDER}"

    scrubbed = _UNCLOSED_SENSITIVE_TAG_RE.sub(_replace_unclosed, scrubbed)
    return scrubbed, count
