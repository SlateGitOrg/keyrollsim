"""Conversions from keyrollsim records to dnspython objects (tests only)."""

from __future__ import annotations

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from keyrollsim import wire

IN = dns.rdataclass.IN


def to_rrset(records: list[wire.RR], covers: int = 0) -> dns.rrset.RRset:
    first = records[0]
    rrset = dns.rrset.RRset(dns.name.from_text(first.name), IN, first.rtype, covers)
    for rr in records:
        rdata = dns.rdata.from_wire(IN, rr.rtype, rr.rdata, 0, len(rr.rdata))
        rrset.add(rdata, rr.ttl)
    return rrset


def dnspython_validates(records, sigs, dnskeys, now: int) -> bool:
    """True when dns.dnssec.validate accepts the RRset with the given RRSIGs and keys."""
    rrset = to_rrset(records)
    keys = {dns.name.from_text(dnskeys[0].name): to_rrset(dnskeys)}
    if not sigs:
        return False
    sigset = to_rrset(sigs, covers=records[0].rtype)
    try:
        dns.dnssec.validate(rrset, sigset, keys, None, now)
    except dns.dnssec.ValidationFailure:
        return False
    return True
