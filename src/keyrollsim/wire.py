"""DNS wire encoding, canonical form (RFC 4034 section 6), key tags and DS digests.

Names are plain lower-case absolute strings such as ``"www.example.test."``. Record data is kept
as wire-format bytes with every embedded name already in canonical (lower-case, uncompressed) form.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterable
from dataclasses import dataclass

CLASS_IN = 1

A, NS, CNAME, SOA, MX, TXT, AAAA, DS, RRSIG, NSEC, DNSKEY = 1, 2, 5, 6, 15, 16, 28, 43, 46, 47, 48

TYPE_NAMES = {
    A: "A",
    NS: "NS",
    CNAME: "CNAME",
    SOA: "SOA",
    MX: "MX",
    TXT: "TXT",
    AAAA: "AAAA",
    DS: "DS",
    RRSIG: "RRSIG",
    NSEC: "NSEC",
    DNSKEY: "DNSKEY",
}
TYPE_NUMBERS = {name: number for number, name in TYPE_NAMES.items()}

DS_SHA256 = 2
FLAG_ZONE = 0x0100
FLAG_SEP = 0x0001


class WireError(ValueError):
    """Malformed name or record data."""


def type_name(rtype: int) -> str:
    return TYPE_NAMES.get(rtype, f"TYPE{rtype}")


def type_number(text: str) -> int:
    upper = text.upper()
    if upper in TYPE_NUMBERS:
        return TYPE_NUMBERS[upper]
    if upper.startswith("TYPE") and upper[4:].isdigit():
        return int(upper[4:])
    raise WireError(f"unknown record type {text!r}")


# --- names -------------------------------------------------------------------------------------


def normalize_name(name: str) -> str:
    """Lower-case absolute form with a trailing dot; the root is ``"."``."""
    name = name.strip().lower()
    if name in ("", "."):
        return "."
    return name if name.endswith(".") else name + "."


def labels(name: str) -> list[str]:
    name = normalize_name(name)
    return [] if name == "." else name[:-1].split(".")


def label_count(name: str) -> int:
    return len(labels(name))


def canonical_key(name: str) -> tuple[bytes, ...]:
    """Sort key for the canonical name order (RFC 4034 section 6.1): labels from the right."""
    return tuple(label.encode("ascii") for label in reversed(labels(name)))


def is_subdomain(name: str, parent: str) -> bool:
    """True when ``name`` equals ``parent`` or lies below it."""
    name, parent = normalize_name(name), normalize_name(parent)
    return parent == "." or name == parent or name.endswith("." + parent)


def parent_name(name: str) -> str:
    parts = labels(name)
    return "." if len(parts) <= 1 else ".".join(parts[1:]) + "."


def name_to_wire(name: str) -> bytes:
    out = bytearray()
    for label in labels(name):
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise WireError(f"bad label {label!r} in {name!r}")
        out.append(len(raw))
        out += raw
    out.append(0)
    if len(out) > 255:
        raise WireError(f"name too long: {name!r}")
    return bytes(out)


def name_from_wire(data: bytes, offset: int = 0) -> tuple[str, int]:
    """Decode an uncompressed name; returns the name and the offset after it."""
    parts: list[str] = []
    while True:
        if offset >= len(data):
            raise WireError("truncated name")
        length = data[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(data):
            raise WireError("bad label length")
        parts.append(data[offset : offset + length].decode("ascii").lower())
        offset += length
    return (".".join(parts) + "." if parts else "."), offset


# --- records -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class RR:
    """One resource record in class IN."""

    name: str
    rtype: int
    ttl: int
    rdata: bytes


def canonical_rdata(rtype: int, rdata: bytes) -> bytes:
    """Lower-case the domain names embedded in NS, MX and SOA data (RFC 4034 section 6.2)."""
    if rtype == NS:
        name, _ = name_from_wire(rdata)
        return name_to_wire(name)
    if rtype == MX:
        name, _ = name_from_wire(rdata, 2)
        return rdata[:2] + name_to_wire(name)
    if rtype == SOA:
        mname, pos = name_from_wire(rdata)
        rname, pos = name_from_wire(rdata, pos)
        return name_to_wire(mname) + name_to_wire(rname) + rdata[pos:]
    return rdata


def rr_wire(name: str, rtype: int, ttl: int, rdata: bytes) -> bytes:
    return name_to_wire(name) + struct.pack("!HHIH", rtype, CLASS_IN, ttl, len(rdata)) + rdata


def canonical_rrset(rrset: Iterable[RR], ttl: int | None = None) -> bytes:
    """Canonical wire form of an RRset: sorted by canonical RDATA, duplicates removed.

    ``ttl`` overrides the record TTL (RRSIG uses the original TTL).
    """
    items = list(rrset)
    if not items:
        raise WireError("empty RRset")
    first = items[0]
    rdatas = sorted({canonical_rdata(first.rtype, rr.rdata) for rr in items})
    use_ttl = first.ttl if ttl is None else ttl
    return b"".join(rr_wire(first.name, first.rtype, use_ttl, rd) for rd in rdatas)


# --- DNSKEY, DS, RRSIG, NSEC -------------------------------------------------------------------


def key_tag(dnskey_rdata: bytes) -> int:
    """Key tag, RFC 4034 appendix B (algorithms other than the obsolete RSA/MD5)."""
    acc = 0
    for index, byte in enumerate(dnskey_rdata):
        acc += byte if index & 1 else byte << 8
    acc += (acc >> 16) & 0xFFFF
    return acc & 0xFFFF


@dataclass(frozen=True)
class Dnskey:
    flags: int
    protocol: int
    algorithm: int
    public_key: bytes

    @property
    def is_zone_key(self) -> bool:
        return bool(self.flags & FLAG_ZONE)

    @property
    def is_sep(self) -> bool:
        return bool(self.flags & FLAG_SEP)


def dnskey_rdata(flags: int, algorithm: int, public_key: bytes) -> bytes:
    return struct.pack("!HBB", flags, 3, algorithm) + public_key


def parse_dnskey(rdata: bytes) -> Dnskey:
    if len(rdata) < 5:
        raise WireError("short DNSKEY")
    flags, protocol, algorithm = struct.unpack("!HBB", rdata[:4])
    return Dnskey(flags, protocol, algorithm, rdata[4:])


def ds_digest(owner: str, dnskey: bytes) -> bytes:
    """SHA-256 digest input is the canonical owner name followed by the DNSKEY RDATA."""
    return hashlib.sha256(name_to_wire(owner) + dnskey).digest()


def ds_rdata(owner: str, dnskey: bytes) -> bytes:
    parsed = parse_dnskey(dnskey)
    head = struct.pack("!HBB", key_tag(dnskey), parsed.algorithm, DS_SHA256)
    return head + ds_digest(owner, dnskey)


@dataclass(frozen=True)
class Ds:
    tag: int
    algorithm: int
    digest_type: int
    digest: bytes


def parse_ds(rdata: bytes) -> Ds:
    if len(rdata) < 4:
        raise WireError("short DS")
    tag, algorithm, digest_type = struct.unpack("!HBB", rdata[:4])
    return Ds(tag, algorithm, digest_type, rdata[4:])


@dataclass(frozen=True)
class Rrsig:
    covered: int
    algorithm: int
    labels: int
    original_ttl: int
    expiration: int
    inception: int
    tag: int
    signer: str
    signature: bytes

    def prefix(self) -> bytes:
        """The RDATA minus the signature: the head of the signed data."""
        return struct.pack(
            "!HBBIIIH",
            self.covered,
            self.algorithm,
            self.labels,
            self.original_ttl,
            self.expiration,
            self.inception,
            self.tag,
        ) + name_to_wire(self.signer)

    def to_rdata(self) -> bytes:
        return self.prefix() + self.signature


def parse_rrsig(rdata: bytes) -> Rrsig:
    if len(rdata) < 18:
        raise WireError("short RRSIG")
    covered, algorithm, nlabels, ttl, exp, inc, tag = struct.unpack("!HBBIIIH", rdata[:18])
    signer, pos = name_from_wire(rdata, 18)
    return Rrsig(covered, algorithm, nlabels, ttl, exp, inc, tag, signer, rdata[pos:])


def covered_type(rrsig_rdata: bytes) -> int:
    return struct.unpack("!H", rrsig_rdata[:2])[0]


def nsec_bitmap(types: Iterable[int]) -> bytes:
    """Encode a type bit map (RFC 4034 section 4.1.2)."""
    windows: dict[int, bytearray] = {}
    for rtype in sorted(set(types)):
        window, bit = divmod(rtype, 256)
        bits = windows.setdefault(window, bytearray(32))
        bits[bit // 8] |= 0x80 >> (bit % 8)
    out = bytearray()
    for window in sorted(windows):
        bits = windows[window].rstrip(b"\x00")
        out += bytes([window, len(bits)]) + bits
    return bytes(out)


def parse_bitmap(data: bytes) -> set[int]:
    types: set[int] = set()
    pos = 0
    while pos < len(data):
        if pos + 2 > len(data):
            raise WireError("truncated type bit map")
        window, length = data[pos], data[pos + 1]
        block = data[pos + 2 : pos + 2 + length]
        if len(block) != length:
            raise WireError("truncated type bit map")
        for index, byte in enumerate(block):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    types.add(window * 256 + index * 8 + bit)
        pos += 2 + length
    return types


def nsec_rdata(next_name: str, types: Iterable[int]) -> bytes:
    return name_to_wire(next_name) + nsec_bitmap(types)


def parse_nsec(rdata: bytes) -> tuple[str, set[int]]:
    next_name, pos = name_from_wire(rdata)
    return next_name, parse_bitmap(rdata[pos:])
