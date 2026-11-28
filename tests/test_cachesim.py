from __future__ import annotations

import pytest
from conftest import EXAMPLES

from keyrollsim import timeline as tl
from keyrollsim.cachesim import (
    CannotRepair,
    build_versions,
    critical_instants,
    may_be_cached,
    repair,
    shift_from,
    shift_step,
    simulate,
)
from keyrollsim.plan import load_plan, parse_plan
from keyrollsim.sign import ALG_ECDSAP256SHA256, ALG_ED25519

PARAMS = tl.Params(dnskey_ttl=3600, data_ttl=1800, ds_ttl=7200, dprp=300, dprp_parent=600)


@pytest.fixture(scope="module")
def too_fast():
    return load_plan(EXAMPLES / "plans" / "zsk-too-fast.yaml")


def test_zsk_too_fast_is_first_bogus_at_3600_with_the_stale_dnskey_and_new_only_signatures(
    too_fast,
):
    report = simulate(too_fast)
    first = report.first_bogus
    assert first is not None and first.t == 3600
    assert len(first.bogus) == 1
    combo = first.bogus[0]
    assert combo.dnskey.members == ("ksk", "old-zsk")  # the DNSKEY RRset without the new key
    assert combo.data.members == ("new-zsk",)  # data signed only by the new key
    assert combo.ds.members == ("ksk",)
    assert combo.verdict.is_bogus and combo.verdict.reason == "no RRSIG by a key in the DNSKEY set"
    assert [i.t for i in report.instants if i.bogus][0] == 3600


def test_safe_signing_time_is_dprp_plus_dnskey_ttl_after_publication(too_fast):
    fix = repair(too_fast)
    first = fix.steps[0]
    assert (first.old_at, first.new_at) == (3600, 86700)
    assert first.new_at == too_fast.dprp + too_fast.dnskey_ttl  # published at t=0
    assert simulate(fix.plan).safe
    # The removal had to move too: Dprp + data TTL after the switch.
    assert fix.steps[1].new_at == 86700 + too_fast.dprp + too_fast.data_ttl


def test_repair_is_minimal_for_every_step(too_fast):
    fix = repair(too_fast)
    plan = too_fast
    for step in fix.steps:
        shorter = shift_from(plan, step.old_at, step.delay - 1)
        later = simulate(shorter).first_bogus
        assert later is not None and later.t <= step.old_at + step.delay - 1
        plan = shift_from(plan, step.old_at, step.delay)


def test_cache_window_boundaries_follow_the_stated_rule():
    from keyrollsim.cachesim import Version

    v = Version("DNSKEY", 0, 100, 200, ("k",), ("k",))
    delay, ttl = 30, 70
    assert not may_be_cached(v, 99, delay, ttl)
    assert may_be_cached(v, 100, delay, ttl)
    assert may_be_cached(v, 299, delay, ttl)  # superseded(200) + 30 + 70 = 300 exclusive
    assert not may_be_cached(v, 300, delay, ttl)
    first = Version("DNSKEY", 0, None, 200, ("k",), ("k",))
    assert may_be_cached(first, 0, delay, ttl)
    assert may_be_cached(Version("DS", 1, 5, None, ("k",)), 10**9, 1, 1)


def test_versions_are_created_only_when_an_rrset_changes(too_fast):
    ds, dnskey, data = build_versions(too_fast)
    assert len(ds) == 1
    assert [v.members for v in dnskey] == [
        ("ksk", "old-zsk"),
        ("ksk", "new-zsk", "old-zsk"),
        ("ksk", "new-zsk"),
    ]
    assert [v.members for v in data] == [("old-zsk",), ("new-zsk",)]
    assert [(v.start, v.end) for v in dnskey] == [(None, 0), (0, 7200), (7200, None)]
    assert [(v.start, v.end) for v in data] == [(None, 3600), (3600, None)]


def test_critical_instants_include_events_and_cache_expiries(too_fast):
    versions = build_versions(too_fast)
    instants = critical_instants(too_fast, versions)
    assert instants[0] == 0 and 3600 in instants and 7200 in instants
    assert 86700 in instants  # first DNSKEY version leaves every cache
    assert instants == sorted(set(instants))


@pytest.mark.parametrize("algorithm", [ALG_ED25519, ALG_ECDSAP256SHA256])
@pytest.mark.parametrize("method", tl.METHODS)
def test_computed_timelines_are_safe_at_every_instant_and_tight(method, algorithm):
    result = tl.build(method, PARAMS, algorithm)
    assert simulate(result.plan).safe
    assert result.constrained  # every method has at least one bounded step
    for t in result.constrained:
        early = simulate(shift_step(result.plan, t, -1))
        assert not early.safe, f"{method}: moving the step at t={t} one second earlier is safe"
        assert early.first_bogus.t == t - 1


@pytest.mark.parametrize("method", tl.METHODS)
def test_a_longer_delay_never_hurts_for_every_method(method):
    """Repair's exponential and binary search assume safety is monotone in the delay."""
    plan = tl.build(method, PARAMS).plan
    for t in tl.build(method, PARAMS).constrained:
        base = shift_from(plan, t, -60)
        first = simulate(base).first_bogus
        assert first is not None
        flags = [
            (lambda r: r is None or r.t > first.t + d)(
                simulate(shift_from(base, first.t, d)).first_bogus
            )
            for d in range(0, 4 * PARAMS.dnskey_ttl + PARAMS.ds_ttl, 450)
        ]
        assert flags[-1], f"{method}: a long delay at t={t} is still unsafe"
        assert flags == sorted(flags), f"{method}: a longer delay made t={t} unsafe again"
        assert simulate(repair(base).plan).safe


def test_unconstrained_steps_can_move_without_harm_but_constrained_ones_cannot():
    result = tl.build(tl.DOUBLE_SIGNATURE_ZSK, PARAMS)
    later = shift_step(result.plan, result.constrained[0], +1)
    assert simulate(later).safe  # waiting longer than the minimum stays safe


def test_double_signature_never_leaves_a_gap_in_signing():
    plan = tl.build(tl.DOUBLE_SIGNATURE_ZSK, PARAMS).plan
    report = simulate(plan)
    assert all(len(v.members) >= 1 for v in report.versions[2])
    assert report.versions[2][1].members == ("new-zsk", "old-zsk")


def test_double_ds_swap_before_the_old_ds_leaves_caches_is_bogus_with_no_matching_ds():
    plan = tl.build(tl.DOUBLE_DS, PARAMS).plan
    swap = PARAMS.dprp_parent + PARAMS.ds_ttl
    early = simulate(shift_step(plan, swap, -1)).first_bogus
    assert early.t == swap - 1
    assert early.bogus[0].verdict.reason == "no matching DS"
    assert early.bogus[0].ds.members == ("old-ksk",)


def test_planted_ksk_plan_removing_the_old_ds_a_day_after_the_swap_is_bogus():
    plan = parse_plan(
        """\
name: ksk-too-fast
zone: example.test.
start: "2027-01-01T00:00:00Z"
ttl: {dnskey: 172800, data: 3600, ds: 172800}
dprp: 300
dprp_parent: 600
keys:
  old-ksk: {role: ksk, seed: 11, initial: [published, signing, ds]}
  new-ksk: {role: ksk, seed: 12}
  zsk: {role: zsk, seed: 21, initial: [published, signing]}
events:
  - {at: 0, action: add-ds, key: new-ksk}
  - {at: 173400, action: publish-key, key: new-ksk}
  - {at: 173400, action: start-signing, key: new-ksk}
  - {at: 173400, action: stop-signing, key: old-ksk}
  - {at: 173400, action: remove-key, key: old-ksk}
  - {at: 259800, action: remove-ds, key: old-ksk}
"""
    )
    first = simulate(plan).first_bogus
    assert first.t == 259800
    assert first.bogus[0].dnskey.members == ("old-ksk", "zsk")
    assert first.bogus[0].ds.members == ("new-ksk",)
    assert first.bogus[0].verdict.reason == "no matching DS"
    assert repair(plan).steps[0].new_at == 173400 + 300 + 172800


def test_plan_that_can_never_be_made_safe_by_delay_is_reported():
    plan = parse_plan(
        """\
name: broken
zone: example.test.
ttl: {dnskey: 100, data: 100, ds: 100}
dprp: 0
dprp_parent: 0
keys:
  ksk: {role: ksk, seed: 1, initial: [published, signing]}
  zsk: {role: zsk, seed: 2, initial: [published, signing]}
events:
  - {at: 0, action: stop-signing, key: zsk}
"""
    )
    # The parent never had a DS, so the very first instant is bogus and no delay helps.
    assert simulate(plan).first_bogus.t == 0
    with pytest.raises(CannotRepair):
        repair(plan, limit=1000)
