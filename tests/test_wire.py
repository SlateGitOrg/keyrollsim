from __future__ import annotations

import base64
import hashlib
import random

import dns.dnssec
import dns.name
import dns.rdata
import pytest
from dnshelpers import IN
from hypothesis import given, settings
from hypothesis import strategies as st

from keyrollsim import example, wire
from keyrollsim.sign import ALG_ECDSAP256SHA256, ALG_ED25519, SigningKey, sign_rrset, verify_rrsig
from keyrollsim.wire import RR

RFC4034_KEY = base64.b64decode(
    "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmm"
    "AphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw=="
)


def test_key_tag_matches_rfc4034_example():
    rdata = wire.dnskey_rdata(256, 5, RFC4034_KEY)
    assert wire.key_tag(rdata) == 60485


def test_sha1_ds_input_matches_rfc4034_example():
    # The RFC's DS uses SHA-1 over the same input layout we use for SHA-256.
    rdata = wire.dnskey_rdata(256, 5, RFC4034_KEY)
    digest = hashlib.sha1(wire.name_to_wire("dskey.example.com.") + rdata).hexdigest().upper()
    assert digest == "2BB183AF5F22588179A53B0A98631FAD1A292118"


@pytest.mark.parametrize("algorithm", [ALG_ED25519, ALG_ECDSAP256SHA256])
def test_key_tags_and_ds_digests_equal_dnspython(algorithm):
    keys = [*example.keys(), SigningKey.from_seed(algorithm, 7, 257)]
    for key in keys:
        dnskey = dns.rdata.from_wire(IN, wire.DNSKEY, key.dnskey, 0, len(key.dnskey))
        assert key.tag == dns.dnssec.key_id(dnskey)
        theirs = dns.dnssec.make_ds(dns.name.from_text("example.test."), dnskey, "SHA256")
        ours = wire.ds_rdata("example.test.", key.dnskey)
        assert ours == theirs.to_wire()


def test_canonical_name_order_follows_rfc4034_section_6_1():
    expected = [
        "example.",
        "a.example.",
        "yljkjljk.a.example.",
        "z.a.example.",
        "zabc.a.example.",
        "z.example.",
        "*.z.example.",
    ]
    shuffled = list(expected)
    random.Random(4).shuffle(shuffled)
    assert sorted(shuffled, key=wire.canonical_key) == expected


def test_names_fold_case_and_round_trip_through_wire():
    assert wire.name_to_wire("WWW.Example.TEST") == b"\x03www\x07example\x04test\x00"
    assert wire.name_from_wire(wire.name_to_wire("a.b.")) == ("a.b.", 5)
    assert wire.name_to_wire(".") == b"\x00"


def test_overlong_label_and_truncated_name_are_rejected():
    with pytest.raises(wire.WireError):
        wire.name_to_wire("x" * 64 + ".example.")
    with pytest.raises(wire.WireError):
        wire.name_from_wire(b"\x05abc")


def test_type_bitmap_matches_hand_computed_bytes_and_round_trips():
    encoded = wire.nsec_bitmap([wire.A, wire.MX, wire.RRSIG, wire.NSEC])
    assert encoded.hex() == "000640010000000" + "3"
    assert wire.parse_bitmap(encoded) == {1, 15, 46, 47}
    high = wire.nsec_bitmap([1, 1234])
    assert high[:3].hex() == "000140"
    assert wire.parse_bitmap(high) == {1, 1234}


def test_subdomain_and_parent_helpers():
    assert wire.is_subdomain("a.b.test.", "test.")
    assert wire.is_subdomain("test.", "test.")
    assert not wire.is_subdomain("atest.", "test.")
    assert wire.parent_name("a.b.test.") == "b.test."
    assert wire.parent_name("test.") == "."


octets = st.binary(min_size=4, max_size=4)


@given(st.lists(octets, min_size=2, max_size=8, unique=True), st.randoms(use_true_random=False))
@settings(max_examples=40, deadline=None)
def test_shuffled_rrset_has_identical_canonical_bytes_and_verifying_signature(addrs, rnd):
    key = SigningKey.from_seed(ALG_ED25519, 3)
    ordered = [RR("h.example.test.", wire.A, 300, a) for a in addrs]
    shuffled = list(ordered)
    rnd.shuffle(shuffled)
    assert wire.canonical_rrset(ordered) == wire.canonical_rrset(shuffled)
    sig = wire.parse_rrsig(sign_rrset(ordered, key, "example.test.", 0, 2**31).rdata)
    dnskey = wire.parse_dnskey(key.dnskey)
    assert verify_rrsig(sig, shuffled, dnskey)


def test_canonical_rrset_lowercases_names_inside_rdata_and_orders_by_rdata():
    mx_upper = wire.canonical_rdata(wire.MX, b"\x00\x0a" + b"\x04MAIL\x00")
    assert mx_upper == b"\x00\x0a\x04mail\x00"
    low, high = RR("e.", wire.A, 1, b"\x01\x01\x01\x01"), RR("e.", wire.A, 1, b"\x02\x00\x00\x00")
    assert wire.canonical_rrset([high, low]) == wire.canonical_rrset([low, high])
    assert wire.canonical_rrset([high, low]).startswith(wire.rr_wire("e.", wire.A, 1, low.rdata))
