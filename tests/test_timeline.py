from __future__ import annotations

import pytest
from conftest import EXAMPLES

from keyrollsim import timeline as tl
from keyrollsim.plan import dump_plan, load_plan, parse_plan
from keyrollsim.sign import ALG_ECDSAP256SHA256

P = tl.Params(dnskey_ttl=3600, data_ttl=1800, ds_ttl=7200, dprp=300, dprp_parent=600)


def times(plan):
    return [(e.at, e.action, e.key) for e in plan.events]


def test_prepublish_zsk_waits_dprp_plus_dnskey_ttl_then_dprp_plus_data_ttl():
    plan = tl.build(tl.PREPUBLISH_ZSK, P).plan
    assert times(plan) == [
        (0, "publish-key", "new-zsk"),
        (3900, "start-signing", "new-zsk"),
        (3900, "stop-signing", "old-zsk"),
        (6000, "remove-key", "old-zsk"),
    ]


def test_double_signature_zsk_waits_dprp_plus_the_larger_ttl():
    plan = tl.build(tl.DOUBLE_SIGNATURE_ZSK, P).plan
    assert times(plan) == [
        (0, "publish-key", "new-zsk"),
        (0, "start-signing", "new-zsk"),
        (3900, "stop-signing", "old-zsk"),
        (3900, "remove-key", "old-zsk"),
    ]
    longer = tl.build(tl.DOUBLE_SIGNATURE_ZSK, tl.Params(100, 9000, 1, 50, 1)).plan
    assert longer.events[-1].at == 9050


def test_double_ds_waits_parent_delay_plus_ds_ttl_then_dprp_plus_dnskey_ttl():
    result = tl.build(tl.DOUBLE_DS, P)
    assert times(result.plan) == [
        (0, "add-ds", "new-ksk"),
        (7800, "publish-key", "new-ksk"),
        (7800, "start-signing", "new-ksk"),
        (7800, "stop-signing", "old-ksk"),
        (7800, "remove-key", "old-ksk"),
        (11700, "remove-ds", "old-ksk"),
    ]
    assert result.constrained == (7800, 11700)


def test_unknown_method_is_rejected():
    with pytest.raises(ValueError, match="unknown method"):
        tl.build("zsk-magic", P)


def test_algorithm_and_start_are_carried_into_the_plan():
    plan = tl.build(tl.PREPUBLISH_ZSK, P, ALG_ECDSAP256SHA256, "2028-02-29T12:00:00Z").plan
    assert {k.algorithm for k in plan.keys} == {ALG_ECDSAP256SHA256}
    assert tl.format_table(plan).splitlines()[2].split()[1] == "2028-02-29T12:00:00Z"


def test_table_has_header_rule_and_one_row_per_event():
    table = tl.format_table(tl.build(tl.DOUBLE_DS, P).plan).splitlines()
    assert table[0].split() == ["t", "(s)", "UTC", "action", "key"]
    assert set(table[1].replace(" ", "")) == {"-"}
    assert len(table) == 2 + 6
    assert table[-1].split() == ["11700", "2027-01-01T03:15:00Z", "remove-ds", "old-ksk"]


def test_emitted_plans_round_trip_through_yaml():
    plan = tl.build(tl.DOUBLE_DS, P).plan
    assert parse_plan(dump_plan(plan)) == plan


@pytest.mark.parametrize(
    "file, method, params",
    [
        ("zsk-prepublish.yaml", tl.PREPUBLISH_ZSK, tl.Params(86400, 3600, 86400, 300, 600)),
        ("ksk-double-ds.yaml", tl.DOUBLE_DS, tl.Params(86400, 3600, 172800, 300, 600)),
    ],
)
def test_committed_safe_plans_are_the_timeline_output(file, method, params):
    committed = (EXAMPLES / "plans" / file).read_text()
    assert committed == dump_plan(tl.build(method, params).plan)
    assert load_plan(EXAMPLES / "plans" / file).name == method
