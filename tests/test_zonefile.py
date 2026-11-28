from __future__ import annotations

import pytest
from conftest import EXAMPLES

from keyrollsim import example, wire
from keyrollsim.zonefile import (
    ZoneFileError,
    parse_zone,
    rdata_to_text,
    serialise_zone,
    text_to_rdata,
)

SAMPLE = """\
$ORIGIN Example.TEST.
$TTL 1h
@   IN SOA ns1 hostmaster ( 7 ; serial
                            2h 15m 2w 1h )
    IN NS  ns1
ns1 600 IN A 192.0.2.1
    IN AAAA 2001:db8::1
www IN MX 10 Mail.Example.Test.
txt IN TXT "say \\"hi\\"" "second ; not a comment" ; trailing comment
"""


def test_directives_relative_names_inherited_owner_and_parentheses():
    zone = parse_zone(SAMPLE)
    assert zone.origin == "example.test."
    soa = zone.rrset("example.test.", wire.SOA)[0]
    assert soa.ttl == 3600
    assert rdata_to_text(wire.SOA, soa.rdata) == (
        "ns1.example.test. hostmaster.example.test. 7 7200 900 1209600 3600"
    )
    assert [rdata_to_text(wire.NS, r.rdata) for r in zone.rrset("example.test.", wire.NS)] == [
        "ns1.example.test."
    ]
    assert zone.rrset("ns1.example.test.", wire.A)[0].ttl == 600
    assert zone.rrset("ns1.example.test.", wire.AAAA)[0].ttl == 3600  # owner inherited


def test_names_in_rdata_are_lower_cased_and_txt_strings_keep_case_and_escapes():
    zone = parse_zone(SAMPLE)
    mx = zone.rrset("www.example.test.", wire.MX)[0]
    assert rdata_to_text(wire.MX, mx.rdata) == "10 mail.example.test."
    txt = zone.rrset("txt.example.test.", wire.TXT)[0]
    assert rdata_to_text(wire.TXT, txt.rdata) == '"say \\"hi\\"" "second ; not a comment"'


def test_serialise_then_parse_round_trips_every_record():
    zone = parse_zone(SAMPLE)
    again = parse_zone(serialise_zone(zone))
    assert again.records == zone.records


def test_committed_zone_file_parses_and_round_trips_with_signatures():
    text = (EXAMPLES / "example.test.zone").read_text()
    zone = parse_zone(text)
    assert serialise_zone(zone) == text
    assert zone == example.signed_zone()


def test_serialisation_puts_soa_first_and_orders_owners_canonically():
    lines = serialise_zone(example.unsigned_zone()).splitlines()
    assert lines[1].startswith("@ 3600 IN SOA")
    owners = [line.split()[0] for line in lines[1:]]
    fqdn = [("example.test." if o == "@" else f"{o}.example.test.") for o in owners]
    assert fqdn == sorted(fqdn, key=wire.canonical_key)


@pytest.mark.parametrize(
    "text, message",
    [
        ("$ORIGIN e.test.\nwww IN A 192.0.2.1\n", "no TTL"),
        ("$TTL 60\nwww IN A 192.0.2.1\n", "no .ORIGIN"),
        ("$ORIGIN e.test.\n$TTL 60\nwww IN A 300.0.0.1\n", "bad A data"),
        ("$ORIGIN e.test.\n$TTL 60\nwww IN SRV 1 1 1 x\n", "unknown record type"),
        ('$ORIGIN e.test.\n$TTL 60\nwww IN TXT "open\n', "unterminated"),
        ("$ORIGIN e.test.\n$TTL 60\nwww IN SOA ( a b 1 2 3 4 5\n", "unbalanced"),
    ],
)
def test_malformed_zone_text_is_rejected_with_a_message(text, message):
    with pytest.raises((ZoneFileError, wire.WireError), match=message):
        parse_zone(text)


def test_dnssec_record_text_round_trips():
    zone = example.signed_zone()
    for rtype in (wire.DNSKEY, wire.RRSIG, wire.NSEC):
        rr = next(r for r in zone.records if r.rtype == rtype)
        tokens = rdata_to_text(rtype, rr.rdata).split()
        assert text_to_rdata(rtype, tokens, zone.origin) == rr.rdata
