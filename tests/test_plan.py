from __future__ import annotations

import pytest
from conftest import EXAMPLES

from keyrollsim.plan import (
    Event,
    PlanError,
    dump_plan,
    initial_state,
    load_plan,
    parse_plan,
    replay,
)
from keyrollsim.timeutil import parse_iso

BASE = """\
name: t
zone: example.test.
start: "2027-01-01T00:00:00Z"
ttl: {dnskey: 100, data: 50, ds: 200}
dprp: 5
dprp_parent: 7
keys:
  ksk: {role: ksk, seed: 1, initial: [published, signing, ds]}
  old: {role: zsk, seed: 2, initial: [published, signing]}
  new: {role: zsk, algorithm: 13, seed: 3}
events:
%s
"""


def plan_with(events: str):
    return parse_plan(BASE % events)


def test_parse_reads_ttls_delays_keys_and_events_in_time_order():
    plan = plan_with(
        "  - {at: 30, action: start-signing, key: new}\n  - {at: 10, action: publish-key, key: new}"
    )
    assert (plan.dnskey_ttl, plan.data_ttl, plan.ds_ttl) == (100, 50, 200)
    assert (plan.dprp, plan.dprp_parent) == (5, 7)
    assert plan.start == parse_iso("2027-01-01T00:00:00Z")
    assert plan.key("new").algorithm == 13 and plan.key("old").algorithm == 15
    states = replay(plan)
    assert [s.at for s in states] == [0, 10, 30]
    assert states[1].published == {"ksk", "old", "new"}
    assert states[2].signing == {"ksk", "old", "new"}


def test_signing_with_an_unpublished_key_is_rejected_naming_the_event():
    with pytest.raises(PlanError) as err:
        plan_with("  - {at: 0, action: start-signing, key: new}")
    message = str(err.value)
    assert "events[0]" in message and "start-signing new" in message
    assert "not published" in message


def test_event_name_uses_the_written_index_even_when_sorted_later():
    with pytest.raises(PlanError, match=r"events\[1\] \(t=5 start-signing new\)"):
        plan_with(
            "  - {at: 10, action: publish-key, key: new}\n"
            "  - {at: 5, action: start-signing, key: new}"
        )


@pytest.mark.parametrize(
    "events, fragment",
    [
        ("  - {at: 0, action: publish-key, key: old}", "already published"),
        ("  - {at: 0, action: remove-key, key: new}", "not published"),
        ("  - {at: 0, action: remove-key, key: old}", "still signing"),
        ("  - {at: 0, action: stop-signing, key: new}", "not signing"),
        ("  - {at: 0, action: add-ds, key: old}", "only a ksk"),
        ("  - {at: 0, action: add-ds, key: ksk}", "already published"),
        ("  - {at: 0, action: remove-ds, key: old}", "no DS"),
        ("  - {at: 0, action: publish-key, key: ghost}", "unknown key"),
        ("  - {at: 0, action: rotate, key: old}", "unknown action"),
        ("  - {at: -1, action: publish-key, key: new}", "negative"),
    ],
)
def test_impossible_events_are_rejected(events, fragment):
    with pytest.raises(PlanError, match=fragment):
        plan_with(events)


def test_removing_the_last_ksk_is_rejected():
    with pytest.raises(PlanError, match="no KSK"):
        plan_with(
            "  - {at: 0, action: stop-signing, key: ksk}\n  - {at: 0, action: remove-key, key: ksk}"
        )


def test_same_time_events_apply_in_written_order():
    plan = plan_with(
        "  - {at: 9, action: publish-key, key: new}\n"
        "  - {at: 9, action: start-signing, key: new}\n"
        "  - {at: 9, action: stop-signing, key: old}\n"
        "  - {at: 9, action: remove-key, key: old}"
    )
    final = replay(plan)[-1]
    assert final.published == {"ksk", "new"} and final.signing == {"ksk", "new"}


@pytest.mark.parametrize(
    "text, fragment",
    [
        ("- just a list", "mapping"),
        ("name: x", "missing field"),
        (BASE.replace("dprp: 5", "dprp: five") % "  []", "integer"),
        (BASE.replace("role: zsk, algorithm: 13", "role: zsk, algorithm: 8") % "  []", "algorithm"),
        (BASE.replace("role: ksk", "role: csk") % "  []", "role"),
    ],
)
def test_malformed_plans_are_rejected(text, fragment):
    with pytest.raises(PlanError, match=fragment):
        parse_plan(text)


def test_dump_and_parse_round_trip():
    plan = load_plan(EXAMPLES / "plans" / "zsk-too-fast.yaml")
    again = parse_plan(dump_plan(plan))
    assert again == plan
    assert initial_state(again).ds == {"ksk"}


def test_a_start_given_as_a_bare_yaml_timestamp_is_read_as_utc():
    text = (BASE % "  []").replace('"2027-01-01T00:00:00Z"', "2027-01-01T00:00:00Z")
    assert parse_plan(text).start == parse_iso("2027-01-01T00:00:00Z")


def test_event_describe_names_time_action_and_key():
    assert Event(3600, "start-signing", "new-zsk").describe() == "t=3600 start-signing new-zsk"
