"""Zone signing and RRSIG verification for Ed25519 (algorithm 15) and ECDSA P-256 (algorithm 13).

Keys are derived from small seed integers so every signature in the repository regenerates byte
for byte: Ed25519 is deterministic by construction and ECDSA uses deterministic nonces (RFC 6979).
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from . import wire
from .wire import RR, Rrsig
from .zonefile import Zone

ALG_ECDSAP256SHA256 = 13
ALG_ED25519 = 15
ALGORITHMS = {ALG_ECDSAP256SHA256: "ECDSAP256SHA256", ALG_ED25519: "ED25519"}

KSK_FLAGS = wire.FLAG_ZONE | wire.FLAG_SEP
ZSK_FLAGS = wire.FLAG_ZONE


@dataclass(frozen=True)
class SigningKey:
    """A DNSKEY together with its private half."""

    algorithm: int
    flags: int
    private: object
    public_key: bytes

    @classmethod
    def from_seed(cls, algorithm: int, seed: int, flags: int = ZSK_FLAGS) -> SigningKey:
        material = hashlib.sha256(f"keyrollsim/{algorithm}/{seed}".encode()).digest()
        if algorithm == ALG_ED25519:
            private = ed25519.Ed25519PrivateKey.from_private_bytes(material)
            raw = private.public_key().public_bytes_raw()
            return cls(algorithm, flags, private, raw)
        if algorithm == ALG_ECDSAP256SHA256:
            order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
            secret = int.from_bytes(material, "big") % (order - 1) + 1
            ec_private = ec.derive_private_key(secret, ec.SECP256R1())
            numbers = ec_private.public_key().public_numbers()
            raw = numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
            return cls(algorithm, flags, ec_private, raw)
        raise ValueError(f"unsupported algorithm {algorithm}")

    @property
    def dnskey(self) -> bytes:
        return wire.dnskey_rdata(self.flags, self.algorithm, self.public_key)

    @property
    def tag(self) -> int:
        return wire.key_tag(self.dnskey)

    def sign(self, data: bytes) -> bytes:
        if self.algorithm == ALG_ED25519:
            return self.private.sign(data)  # type: ignore[attr-defined]
        r, s = decode_dss_signature(
            self.private.sign(  # type: ignore[attr-defined]
                data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)
            )
        )
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_signature(dnskey: wire.Dnskey, data: bytes, signature: bytes) -> bool:
    """Check one signature against a DNSKEY's public key. False for any failure."""
    try:
        if dnskey.algorithm == ALG_ED25519:
            pub = ed25519.Ed25519PublicKey.from_public_bytes(dnskey.public_key)
            pub.verify(signature, data)
            return True
        if dnskey.algorithm == ALG_ECDSAP256SHA256:
            if len(signature) != 64 or len(dnskey.public_key) != 64:
                return False
            ec_pub = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), b"\x04" + dnskey.public_key
            )
            der = encode_dss_signature(
                int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
            )
            ec_pub.verify(der, data, ec.ECDSA(hashes.SHA256()))
            return True
    except (InvalidSignature, ValueError):
        return False
    return False


def signed_data(rrsig_prefix: bytes, rrset: Sequence[RR], original_ttl: int) -> bytes:
    """RRSIG_RDATA (without the signature) followed by the canonical RRset (RFC 4034 3.1.8.1)."""
    return rrsig_prefix + wire.canonical_rrset(rrset, original_ttl)


def sign_rrset(
    rrset: Sequence[RR], key: SigningKey, signer: str, inception: int, expiration: int
) -> RR:
    first = rrset[0]
    owner_labels = wire.labels(first.name)
    count = len(owner_labels) - (1 if owner_labels and owner_labels[0] == "*" else 0)
    head = Rrsig(
        covered=first.rtype,
        algorithm=key.algorithm,
        labels=count,
        original_ttl=first.ttl,
        expiration=expiration,
        inception=inception,
        tag=key.tag,
        signer=wire.normalize_name(signer),
        signature=b"",
    )
    signature = key.sign(signed_data(head.prefix(), rrset, first.ttl))
    sig = replace(head, signature=signature)
    return RR(first.name, wire.RRSIG, first.ttl, sig.to_rdata())


def verify_rrsig(rrsig: Rrsig, rrset: Sequence[RR], dnskey: wire.Dnskey) -> bool:
    """Cryptographic check only; validity times and key selection belong to the caller."""
    if not rrset or rrsig.covered != rrset[0].rtype:
        return False
    if rrsig.labels != wire.label_count(rrset[0].name):
        return False  # wildcard expansion is out of scope
    data = signed_data(rrsig.prefix(), rrset, rrsig.original_ttl)
    return verify_signature(dnskey, data, rrsig.signature)


# --- zone signing ------------------------------------------------------------------------------


def _authoritative_names(zone: Zone) -> list[str]:
    cuts = zone.delegation_cuts()
    keep = []
    for name in zone.names():
        below = any(name != cut and wire.is_subdomain(name, cut) for cut in cuts)
        if not below:
            keep.append(name)
    return keep


def build_nsec_chain(zone: Zone, ttl: int) -> list[RR]:
    """One NSEC per authoritative name in canonical order, the last pointing at the apex."""
    names = _authoritative_names(zone)
    records = []
    for index, name in enumerate(names):
        types = set(zone.types_at(name)) - {wire.RRSIG, wire.NSEC}
        types |= {wire.RRSIG, wire.NSEC}
        nxt = names[(index + 1) % len(names)]
        records.append(RR(name, wire.NSEC, ttl, wire.nsec_rdata(nxt, types)))
    return records


def sign_zone(
    unsigned: Zone,
    ksks: Sequence[SigningKey],
    zsks: Sequence[SigningKey],
    inception: int,
    expiration: int,
    nsec_ttl: int | None = None,
    dnskey_ttl: int = 3600,
) -> Zone:
    """Add DNSKEY, NSEC and RRSIG records. KSKs sign the DNSKEY RRset, ZSKs everything else."""
    origin = unsigned.origin
    base = [rr for rr in unsigned.records if rr.rtype not in (wire.DNSKEY, wire.RRSIG, wire.NSEC)]
    base += [RR(origin, wire.DNSKEY, dnskey_ttl, k.dnskey) for k in [*ksks, *zsks]]
    plain = Zone(origin, base)
    if nsec_ttl is None:
        soa = plain.rrset(origin, wire.SOA)
        nsec_ttl = int.from_bytes(soa[0].rdata[-4:], "big") if soa else 3600
    with_nsec = Zone(origin, [*plain.records, *build_nsec_chain(plain, nsec_ttl)])
    cuts = with_nsec.delegation_cuts()
    names = set(_authoritative_names(with_nsec))
    signatures: list[RR] = []
    for name, rtype in with_nsec.rrset_keys():
        if name not in names or (rtype == wire.NS and name in cuts):
            continue
        rrset = with_nsec.rrset(name, rtype)
        signers = ksks if rtype == wire.DNSKEY else zsks
        signatures += [sign_rrset(rrset, k, origin, inception, expiration) for k in signers]
    return Zone(origin, [*with_nsec.records, *signatures])


def resign(
    zone: Zone, name: str, rtype: int, keys: Iterable[SigningKey], inception: int, expiration: int
) -> Zone:
    """Replace the signatures over one RRset (used to build deliberately broken zones)."""
    rrset = zone.rrset(name, rtype)
    old = zone.rrsigs(name, rtype)
    new = [sign_rrset(rrset, k, zone.origin, inception, expiration) for k in keys]
    return Zone(zone.origin, [*zone.without(old).records, *new])
