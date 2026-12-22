"""Secret redaction tests for pfSense config.xml."""

from __future__ import annotations

from pfsense_mcp import parsers, redactor


def test_redact_config_xml_scrubs_secrets_and_preserves_structure():
    sample_xml = """<?xml version="1.0"?>
<pfsense>
  <system>
    <hostname>fw-acme</hostname>
    <user>
      <name>admin</name>
      <bcrypt-hash>$2b$10$supersecrethashvalue</bcrypt-hash>
    </user>
  </system>
  <cert>
    <descr>WebGUI Cert</descr>
    <crt>LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t</crt>
    <prv>LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t</prv>
  </cert>
  <ipsec>
    <phase1>
      <pre-shared-key>my-ipsec-psk-123</pre-shared-key>
    </phase1>
  </ipsec>
  <openvpn>
    <openvpn-server>
      <tls>secret-tls-key-blob</tls>
    </openvpn-server>
  </openvpn>
  <snmpd>
    <rocommunity>private-snmp-string</rocommunity>
  </snmpd>
</pfsense>
"""
    scrubbed, count = redactor.redact_config_xml(sample_xml)
    assert count == 5
    assert "supersecrethashvalue" not in scrubbed
    assert "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t" not in scrubbed
    assert "my-ipsec-psk-123" not in scrubbed
    assert "secret-tls-key-blob" not in scrubbed
    assert "private-snmp-string" not in scrubbed
    # Public/non-secret fields remain intact
    assert "<hostname>fw-acme</hostname>" in scrubbed
    assert "<name>admin</name>" in scrubbed
    assert "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t" in scrubbed
    assert scrubbed.count(redactor.REDACTED_PLACEHOLDER) == 5


def test_redact_config_xml_handles_truncated_unclosed_tag():
    truncated = "<pfsense><cert><prv>SUPER_SECRET_TRUNCATED_KEY_DATA"
    scrubbed, count = redactor.redact_config_xml(truncated)
    assert count == 1
    assert "SUPER_SECRET_TRUNCATED_KEY_DATA" not in scrubbed
    assert scrubbed.endswith(redactor.REDACTED_PLACEHOLDER)


def test_redact_xml_element_in_place():
    xml = (
        "<pfsense><radius><radius_secret>s3cr3t</radius_secret>"
        "<host>192.168.10.10</host></radius></pfsense>"
    )
    root = parsers.parse_xml_recover(xml)
    assert root is not None
    count = redactor.redact_xml_element(root)
    assert count == 1
    assert root.findtext(".//radius_secret") == redactor.REDACTED_PLACEHOLDER
    assert root.findtext(".//host") == "192.168.10.10"


def test_redact_config_xml_scrubs_freeform_secrets_in_descriptions_and_packages():
    xml = """<?xml version="1.0"?>
<pfsense>
  <hasync>
    <syncpassword>ha-sync-secret-99</syncpassword>
  </hasync>
  <filter>
    <rule>
      <descr>Partner VPN tunnel - psk=MyTunnelPSK9912 token=ghp_1234567890abcdefghij123456</descr>
    </rule>
  </filter>
  <installedpackages>
    <haproxy>
      <advanced>
      http-request set-header Authorization: Bearer eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.sig1234567
      # backend url https://svcuser:TopSecretPass@192.168.10.50:8443/api
      </advanced>
    </haproxy>
    <freeradius>
      <custom_options>
        shared_secret = RadiusShared99
        -----BEGIN RSA PRIVATE KEY-----
        MIIEpAIBAAKCAQEAtestkeydata
        -----END RSA PRIVATE KEY-----
      </custom_options>
    </freeradius>
  </installedpackages>
</pfsense>
"""
    scrubbed, count = redactor.redact_config_xml(xml)
    assert count >= 6
    for leaked in (
        "ha-sync-secret-99",
        "MyTunnelPSK9912",
        "ghp_1234567890abcdefghij123456",
        "eyJhbGciOiJIUzI1",
        "TopSecretPass",
        "RadiusShared99",
        "MIIEpAIBAAKCAQEAtestkeydata",
    ):
        assert leaked not in scrubbed
    # XML structure remains valid and parseable
    root = parsers.parse_xml_recover(scrubbed)
    assert root is not None
    assert "Partner VPN tunnel" in (root.findtext(".//filter/rule/descr") or "")
    assert "svcuser:[REDACTED]@192.168.10.50:8443/api" in scrubbed


def test_redact_text_secrets_is_idempotent():
    sample = "auth_param basic program /usr/local/libexec/squid/basic_ldap_auth bindpw=SuperPass1"
    once, count1 = redactor.redact_text_secrets(sample)
    twice, count2 = redactor.redact_text_secrets(once)
    assert count1 == 1
    assert count2 == 0
    assert once == twice
    assert "SuperPass1" not in once
