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
