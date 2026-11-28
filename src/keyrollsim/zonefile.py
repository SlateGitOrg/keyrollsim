"""Master-file subset parser and serialiser, and the in-memory ``Zone``.

Supported: ``$ORIGIN``, ``$TTL``, relative names, ``@``, an omitted owner, parentheses, comments,
and the record types SOA, NS, A, AAAA, MX, TXT, DS, DNSKEY, RRSIG and NSEC. All names are folded to
lower case on the way in.
"""

from __future__ import annotations

import base64
import ipaddress
import struct
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from . import wire
from .timeutil import format_sigtime, parse_duration, parse_sigtime
from .wire import RR


class ZoneFileError(ValueError):
    """A line of a zone file could not be understood."""


@dataclass(frozen=True)
class Zone:
    """A set of records under one origin, indexed by owner and type."""

    origin: str
    records: tuple[RR, ...]
    _index: dict[tuple[str, int], list[RR]] = field(
        init=False, repr=False, compare=False, hash=False
    )

    def __init__(self, origin: str, records: Iterable[RR]) -> None:
        object.__setattr__(self, "origin", wire.normalize_name(origin))
        unique = {(rr.name, rr.rtype, rr.rdata): rr for rr in records}
        ordered = tuple(unique[key] for key in sorted(unique, key=_record_sort_key))
        object.__setattr__(self, "records", ordered)
        index: dict[tuple[str, int], list[RR]] = defaultdict(list)
        for rr in ordered:
            index[(rr.name, rr.rtype)].append(rr)
        object.__setattr__(self, "_index", dict(index))

    def rrset(self, name: str, rtype: int) -> list[RR]:
        return list(self._index.get((wire.normalize_name(name), rtype), []))

    def rrsigs(self, name: str, covered: int) -> list[RR]:
        name = wire.normalize_name(name)
        return [
            rr
            for rr in self._index.get((name, wire.RRSIG), [])
            if wire.covered_type(rr.rdata) == covered
        ]

    def names(self) -> list[str]:
        return sorted({name for name, _ in self._index}, key=wire.canonical_key)

    def types_at(self, name: str) -> set[int]:
        name = wire.normalize_name(name)
        return {rtype for owner, rtype in self._index if owner == name}

    def rrset_keys(self) -> list[tuple[str, int]]:
        return sorted(self._index, key=lambda k: (wire.canonical_key(k[0]), k[1]))

    def with_records(self, records: Iterable[RR]) -> Zone:
        return Zone(self.origin, records)

    def without(self, drop: Iterable[RR]) -> Zone:
        gone = set(drop)
        return Zone(self.origin, [rr for rr in self.records if rr not in gone])

    def delegation_cuts(self) -> list[str]:
        return [
            name for name, rtype in self.rrset_keys() if rtype == wire.NS and name != self.origin
        ]

    def cut_above(self, name: str) -> str | None:
        """The delegation point at or above ``name`` (below the origin), if any."""
        best = None
        for cut in self.delegation_cuts():
            if wire.is_subdomain(name, cut) and (best is None or len(cut) > len(best)):
                best = cut
        return best


def _record_sort_key(key: tuple[str, int, bytes]) -> tuple:
    name, rtype, rdata = key
    return (wire.canonical_key(name), rtype, rdata)


# --- tokeniser ---------------------------------------------------------------------------------


class _Quoted(str):
    """A token that came from a quoted string."""


def _tokenise(text: str) -> list[tuple[bool, list[str]]]:
    """Split into logical entries: (starts with whitespace, tokens)."""
    entries: list[tuple[bool, list[str]]] = []
    tokens: list[str] = []
    lead = False
    depth = 0
    at_line_start = True
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            if depth == 0:
                if tokens:
                    entries.append((lead, tokens))
                tokens = []
            at_line_start = True
            i += 1
            continue
        if at_line_start:
            if depth == 0 and not tokens:
                lead = ch in " \t"
            at_line_start = False
        if ch in " \t\r":
            i += 1
        elif ch == ";":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "(":
            depth += 1
            i += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise ZoneFileError("unbalanced )")
            i += 1
        elif ch == '"':
            i += 1
            chars: list[str] = []
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1].isdigit() and text[i + 1 : i + 4].isdigit():
                        chars.append(chr(int(text[i + 1 : i + 4])))
                        i += 4
                        continue
                    chars.append(text[i + 1])
                    i += 2
                    continue
                chars.append(text[i])
                i += 1
            if i >= n:
                raise ZoneFileError("unterminated string")
            i += 1
            tokens.append(_Quoted("".join(chars)))
        else:
            start = i
            while i < n and text[i] not in ' \t\r\n;()"':
                i += 1
            tokens.append(text[start:i])
    if depth:
        raise ZoneFileError("unbalanced (")
    if tokens:
        entries.append((lead, tokens))
    return entries


# --- text <-> rdata ----------------------------------------------------------------------------


def _absolute(token: str, origin: str) -> str:
    if token == "@":
        return origin
    if token.endswith("."):
        return wire.normalize_name(token)
    return wire.normalize_name(f"{token}.{origin}")


def text_to_rdata(rtype: int, tokens: list[str], origin: str) -> bytes:
    try:
        return _text_to_rdata(rtype, tokens, origin)
    except (ValueError, IndexError, struct.error) as exc:
        raise ZoneFileError(
            f"bad {wire.type_name(rtype)} data {' '.join(tokens)!r}: {exc}"
        ) from exc


def _text_to_rdata(rtype: int, tokens: list[str], origin: str) -> bytes:
    if rtype == wire.A:
        return ipaddress.IPv4Address(tokens[0]).packed
    if rtype == wire.AAAA:
        return ipaddress.IPv6Address(tokens[0]).packed
    if rtype == wire.NS:
        return wire.name_to_wire(_absolute(tokens[0], origin))
    if rtype == wire.MX:
        return struct.pack("!H", int(tokens[0])) + wire.name_to_wire(_absolute(tokens[1], origin))
    if rtype == wire.TXT:
        out = b""
        for token in tokens:
            chunk = str(token).encode("utf-8")
            if len(chunk) > 255:
                raise ValueError("character string over 255 bytes")
            out += bytes([len(chunk)]) + chunk
        return out
    if rtype == wire.SOA:
        mname = wire.name_to_wire(_absolute(tokens[0], origin))
        rname = wire.name_to_wire(_absolute(tokens[1], origin))
        numbers = [parse_duration(t) for t in tokens[2:7]]
        return mname + rname + struct.pack("!IIIII", *numbers)
    if rtype == wire.DS:
        digest = bytes.fromhex("".join(tokens[3:]))
        return struct.pack("!HBB", int(tokens[0]), int(tokens[1]), int(tokens[2])) + digest
    if rtype == wire.DNSKEY:
        key = base64.b64decode("".join(tokens[3:]), validate=True)
        return struct.pack("!HBB", int(tokens[0]), int(tokens[1]), int(tokens[2])) + key
    if rtype == wire.RRSIG:
        sig = wire.Rrsig(
            covered=wire.type_number(tokens[0]),
            algorithm=int(tokens[1]),
            labels=int(tokens[2]),
            original_ttl=parse_duration(tokens[3]),
            expiration=parse_sigtime(tokens[4]),
            inception=parse_sigtime(tokens[5]),
            tag=int(tokens[6]),
            signer=_absolute(tokens[7], origin),
            signature=base64.b64decode("".join(tokens[8:]), validate=True),
        )
        return sig.to_rdata()
    if rtype == wire.NSEC:
        types = [wire.type_number(t) for t in tokens[1:]]
        return wire.nsec_rdata(_absolute(tokens[0], origin), types)
    raise ValueError(f"unsupported record type {wire.type_name(rtype)}")


def _txt_quote(chunk: bytes) -> str:
    out = ['"']
    for byte in chunk:
        ch = chr(byte)
        if ch in '"\\':
            out.append("\\" + ch)
        elif 32 <= byte < 127:
            out.append(ch)
        else:
            out.append(f"\\{byte:03d}")
    out.append('"')
    return "".join(out)


def rdata_to_text(rtype: int, rdata: bytes) -> str:
    if rtype == wire.A:
        return str(ipaddress.IPv4Address(rdata))
    if rtype == wire.AAAA:
        return str(ipaddress.IPv6Address(rdata))
    if rtype == wire.NS:
        return wire.name_from_wire(rdata)[0]
    if rtype == wire.MX:
        return f"{struct.unpack('!H', rdata[:2])[0]} {wire.name_from_wire(rdata, 2)[0]}"
    if rtype == wire.TXT:
        chunks, pos = [], 0
        while pos < len(rdata):
            length = rdata[pos]
            chunks.append(_txt_quote(rdata[pos + 1 : pos + 1 + length]))
            pos += 1 + length
        return " ".join(chunks)
    if rtype == wire.SOA:
        mname, pos = wire.name_from_wire(rdata)
        rname, pos = wire.name_from_wire(rdata, pos)
        nums = struct.unpack("!IIIII", rdata[pos : pos + 20])
        return f"{mname} {rname} {' '.join(str(n) for n in nums)}"
    if rtype == wire.DS:
        ds = wire.parse_ds(rdata)
        return f"{ds.tag} {ds.algorithm} {ds.digest_type} {ds.digest.hex().upper()}"
    if rtype == wire.DNSKEY:
        key = wire.parse_dnskey(rdata)
        b64 = base64.b64encode(key.public_key).decode()
        return f"{key.flags} {key.protocol} {key.algorithm} {b64}"
    if rtype == wire.RRSIG:
        sig = wire.parse_rrsig(rdata)
        b64 = base64.b64encode(sig.signature).decode()
        return (
            f"{wire.type_name(sig.covered)} {sig.algorithm} {sig.labels} {sig.original_ttl} "
            f"{format_sigtime(sig.expiration)} {format_sigtime(sig.inception)} {sig.tag} "
            f"{sig.signer} {b64}"
        )
    if rtype == wire.NSEC:
        next_name, types = wire.parse_nsec(rdata)
        names = " ".join(wire.type_name(t) for t in sorted(types))
        return f"{next_name} {names}"
    raise ValueError(f"unsupported record type {wire.type_name(rtype)}")


# --- parse / serialise -------------------------------------------------------------------------


def _is_ttl(token: str) -> bool:
    try:
        parse_duration(token)
    except ValueError:
        return False
    return True


def parse_zone(text: str, origin: str | None = None) -> Zone:
    """Parse master-file text. ``origin`` may come from the argument or a ``$ORIGIN`` line."""
    current_origin = wire.normalize_name(origin) if origin else None
    default_ttl: int | None = None
    last_owner: str | None = None
    records: list[RR] = []
    for lead, tokens in _tokenise(text):
        head = str(tokens[0])
        if not lead and head.upper() == "$ORIGIN":
            current_origin = wire.normalize_name(str(tokens[1]))
            continue
        if not lead and head.upper() == "$TTL":
            default_ttl = parse_duration(str(tokens[1]))
            continue
        if current_origin is None:
            raise ZoneFileError("no $ORIGIN before the first record")
        if lead:
            if last_owner is None:
                raise ZoneFileError("record with no owner")
            owner, rest = last_owner, tokens
        else:
            owner, rest = _absolute(head, current_origin), tokens[1:]
        last_owner = owner
        ttl: int | None = None
        pos = 0
        while pos < len(rest) and not isinstance(rest[pos], _Quoted):
            word = rest[pos]
            if word.upper() == "IN":
                pos += 1
            elif ttl is None and _is_ttl(word) and word[0].isdigit():
                ttl = parse_duration(word)
                pos += 1
            else:
                break
        if pos >= len(rest):
            raise ZoneFileError(f"no record type for {owner}")
        rtype = wire.type_number(rest[pos])
        if ttl is None:
            ttl = default_ttl
        if ttl is None:
            raise ZoneFileError(f"no TTL for {owner}")
        rdata = text_to_rdata(rtype, list(rest[pos + 1 :]), current_origin)
        records.append(RR(owner, rtype, ttl, rdata))
    if current_origin is None:
        raise ZoneFileError("empty zone file")
    return Zone(current_origin, records)


def _relative(name: str, origin: str) -> str:
    if name == origin:
        return "@"
    if name.endswith("." + origin):
        return name[: -len(origin) - 1]
    return name


def serialise_zone(zone: Zone) -> str:
    """Deterministic text: SOA first, then canonical owner order, then type and RDATA."""
    lines = [f"$ORIGIN {zone.origin}"]
    ordered = sorted(
        zone.records,
        key=lambda rr: (
            wire.canonical_key(rr.name),
            0 if (rr.name == zone.origin and rr.rtype == wire.SOA) else 1,
            rr.rtype,
            rr.rdata,
        ),
    )
    soa_first = [rr for rr in ordered if rr.rtype == wire.SOA and rr.name == zone.origin]
    rest = [rr for rr in ordered if rr not in soa_first]
    for rr in soa_first + rest:
        owner = _relative(rr.name, zone.origin)
        lines.append(
            f"{owner} {rr.ttl} IN {wire.type_name(rr.rtype)} {rdata_to_text(rr.rtype, rr.rdata)}"
        )
    return "\n".join(lines) + "\n"
