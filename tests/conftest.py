from __future__ import annotations

import re
from pathlib import Path

import pytest

from keyrollsim import example
from keyrollsim.parent import build_parent, trust_anchor
from keyrollsim.timeutil import parse_iso
from keyrollsim.wire import DNSKEY, ds_rdata, parse_dnskey

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
NOW = parse_iso("2027-01-01T00:00:00Z")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def clean(text: str) -> str:
    """Strip ANSI codes and collapse whitespace so CLI output compares the same everywhere."""
    return re.sub(r"\s+", " ", ANSI.sub("", text)).strip()


@pytest.fixture(scope="session")
def zone():
    return example.signed_zone()


@pytest.fixture(scope="session")
def parent(zone):
    ds = [
        ds_rdata(zone.origin, rr.rdata)
        for rr in zone.rrset(zone.origin, DNSKEY)
        if parse_dnskey(rr.rdata).is_sep
    ]
    return build_parent(zone.origin, ds)


@pytest.fixture(scope="session")
def anchors():
    return [trust_anchor()]
