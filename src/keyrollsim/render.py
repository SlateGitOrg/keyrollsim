"""Plain-text rendering of validation results and rollover reports."""

from __future__ import annotations

from . import wire
from .cachesim import Instant, Repair, Report, Version, cache_delays
from .timeline import format_table
from .timeutil import format_iso
from .validate import RrsetResult, Verdict


def render_zone_results(results: list[RrsetResult], show_all: bool = False) -> list[str]:
    counts = {"secure": 0, "insecure": 0, "bogus": 0}
    lines = []
    for item in results:
        counts[item.verdict.status] += 1
        if item.verdict.is_secure and not show_all:
            continue
        note = f"  {item.verdict.reason}" if item.verdict.reason else ""
        lines.append(
            f"  {item.verdict.status:<8}  {item.name} {wire.type_name(item.rtype)}{note}".rstrip()
        )
    lines.append(
        f"summary: {counts['secure']} secure, {counts['insecure']} insecure, "
        f"{counts['bogus']} bogus RRsets"
    )
    return lines


def render_query(name: str, rtype: int, verdict: Verdict) -> str:
    return f"query {name} {wire.type_name(rtype)}: {verdict}"


def _version_line(version: Version, delays: tuple[int, int]) -> str:
    if version.end is None:
        life = "current" if version.start is not None else "initial, never superseded"
    else:
        until = version.end + delays[0] + delays[1]
        life = f"superseded at t={version.end}, may stay cached until t={until}"
    return f"{version.label()}  ({life})"


def render_instant(report: Report, instant: Instant) -> list[str]:
    plan = report.plan
    delays = cache_delays(plan)
    lines = [
        f"first bogus instant: {format_iso(plan.start + instant.t)} (t={instant.t} s)",
        f"  {len(instant.bogus)} of {instant.combinations} cache combinations fail there",
    ]
    for combo in instant.bogus[:4]:
        lines.append("  a resolver may hold:")
        for version in (combo.ds, combo.dnskey, combo.data):
            lines.append(f"    {_version_line(version, delays[version.kind])}")
        lines.append(f"    verdict: {combo.verdict}")
    return lines


def render_check(report: Report, repair: Repair | None) -> list[str]:
    plan = report.plan
    lines = [
        f"plan {plan.name}: zone {plan.zone}, start {format_iso(plan.start)}",
        f"{len(plan.events)} events, {len(report.instants)} critical instants, "
        f"{report.combinations} cache combinations validated",
    ]
    first = report.first_bogus
    if first is None:
        lines.append("SAFE: every combination of cached versions validates at every instant")
        return lines
    lines.append("UNSAFE")
    lines += render_instant(report, first)
    if repair is not None and repair.steps:
        step = repair.steps[0]
        lines.append(
            f"earliest safe time for the step at t={step.old_at}: t={step.new_at} "
            f"({format_iso(plan.start + step.new_at)}), {step.delay} s later"
        )
        lines.append("repaired schedule (each step delayed as little as possible):")
        lines += ["  " + row for row in format_table(repair.plan).splitlines()]
    return lines
