from __future__ import annotations

import pytest
from conftest import EXAMPLES

from keyrollsim import example, wire
from keyrollsim.sign import (
    ALG_ECDSAP256SHA256,
    ALG_ED25519,
    KSK_FLAGS,
    SigningKey,
    sign_rrset,
    sign_zone,
    verify_rrsig,
)
from keyrollsim.timeutil import parse_iso
from keyrollsim.wire import RR
from keyrollsim.zonefile import parse_zone

RRSET = [RR("www.example.test.", wire.A, 300, bytes([192, 0, 2, 7]))]


def test_example_zone_regenerates_byte_for_byte():
    assert example.signed_zone_text() == (EXAMPLES / "example.test.zone").read_text()
    assert example.anchor_text() == (EXAMPLES / "anchor.ds").read_text()


@pytest.mark.parametrize("algorithm", [ALG_ED25519, ALG_ECDSAP256SHA256])
def test_signatures_are_deterministic_and_verify(algorithm):
    key = SigningKey.from_seed(algorithm, 5)
    first = sign_rrset(RRSET, key, "example.test.", 10, 20)
    second = sign_rrset(RRSET, key, "example.test.", 10, 20)
    assert first == second
    sig = wire.parse_rrsig(first.rdata)
    assert sig.algorithm == algorithm and sig.tag == key.tag and sig.labels == 3
    assert len(sig.signature) == 64
    assert verify_rrsig(sig, RRSET, wire.parse_dnskey(key.dnskey))


@pytest.mark.parametrize("algorithm", [ALG_ED25519, ALG_ECDSAP256SHA256])
def test_tampered_data_wrong_key_and_wrong_ttl_fail_verification(algorithm):
    key = SigningKey.from_seed(algorithm, 5)
    other = SigningKey.from_seed(algorithm, 6)
    sig = wire.parse_rrsig(sign_rrset(RRSET, key, "example.test.", 10, 20).rdata)
    good = wire.parse_dnskey(key.dnskey)
    flipped = [RR(RRSET[0].name, wire.A, 300, bytes([192, 0, 2, 8]))]
    assert not verify_rrsig(sig, flipped, good)
    assert not verify_rrsig(sig, RRSET, wire.parse_dnskey(other.dnskey))
    # The RRSIG carries the original TTL, so a cache-decremented TTL still verifies.
    aged = [RR(RRSET[0].name, wire.A, 17, RRSET[0].rdata)]
    assert verify_rrsig(sig, aged, good)


def test_different_seeds_and_algorithms_give_different_keys():
    tags = {
        (a, s): SigningKey.from_seed(a, s).public_key
        for a in (ALG_ED25519, ALG_ECDSAP256SHA256)
        for s in (1, 2)
    }
    assert len(set(tags.values())) == 4
    assert len(SigningKey.from_seed(ALG_ECDSAP256SHA256, 1).public_key) == 64


def test_sign_zone_builds_a_complete_nsec_chain_and_signs_every_authoritative_rrset(zone):
    names = [n for n in zone.names() if not n.endswith(".lab.example.test.")]
    nsec_owners = [rr.name for rr in zone.records if rr.rtype == wire.NSEC]
    assert nsec_owners == names
    chain = {rr.name: wire.parse_nsec(rr.rdata)[0] for rr in zone.records if rr.rtype == wire.NSEC}
    assert chain[names[-1]] == zone.origin  # wraps to the apex
    for here, nxt in zip(names, names[1:], strict=False):
        assert chain[here] == nxt
    for name, rtype in zone.rrset_keys():
        if rtype == wire.RRSIG or (name == "lab.example.test." and rtype == wire.NS):
            continue
        assert zone.rrsigs(name, rtype), (name, wire.type_name(rtype))
    assert not zone.rrsigs("lab.example.test.", wire.NS)


def test_delegation_nsec_lists_ns_but_not_ds(zone):
    nsec = zone.rrset("lab.example.test.", wire.NSEC)[0]
    _, types = wire.parse_nsec(nsec.rdata)
    assert types == {wire.NS, wire.RRSIG, wire.NSEC}


def test_ksk_signs_only_the_dnskey_rrset_and_zsk_everything_else(zone):
    ksk, zsk = example.keys()
    for rr in zone.records:
        if rr.rtype != wire.RRSIG:
            continue
        sig = wire.parse_rrsig(rr.rdata)
        expected = ksk.tag if sig.covered == wire.DNSKEY else zsk.tag
        assert sig.tag == expected


def test_sign_zone_honours_inception_and_expiration_and_wildcard_label_count():
    ksk = SigningKey.from_seed(ALG_ED25519, 1, KSK_FLAGS)
    zsk = SigningKey.from_seed(ALG_ED25519, 2)
    text = (
        "$ORIGIN w.test.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
        "*.sub IN A 192.0.2.2\n"
    )
    signed = sign_zone(parse_zone(text), [ksk], [zsk], parse_iso("2027-01-01T00:00:00Z"), 99)
    wild = wire.parse_rrsig(signed.rrsigs("*.sub.w.test.", wire.A)[0].rdata)
    assert wild.labels == 3  # *.sub.w.test. has four labels; the wildcard label is not counted
    assert wild.inception == parse_iso("2027-01-01T00:00:00Z") and wild.expiration == 99
