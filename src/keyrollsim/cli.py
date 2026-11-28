"""Command line: validate, check, timeline, example and demo."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from . import example, wire
from .cachesim import CannotRepair, repair, simulate
from .parent import build_parent, trust_anchor
from .plan import PlanError, dump_plan, load_plan, parse_plan
from .render import render_check, render_query, render_zone_results
from .sign import ALG_ECDSAP256SHA256, ALG_ED25519
from .timeline import DEFAULT_START, METHODS, Params, build, format_table
from .timeutil import format_iso, parse_iso
from .validate import establish_trust, validate_answer, validate_zone
from .wire import RR
from .zonefile import Zone, ZoneFileError, parse_zone

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    help="DNSSEC validation and rollover checking over every resolver cache state.",
)


def _fail(message: str, code: int = 2) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code)


def _read_zone(path: Path) -> Zone:
    try:
        return parse_zone(path.read_text(encoding="utf-8"))
    except (OSError, ZoneFileError, wire.WireError) as exc:
        raise _fail(f"{path}: {exc}") from exc


def _read_anchors(path: Path) -> list[RR]:
    try:
        zone = parse_zone(path.read_text(encoding="utf-8"), origin="test.")
    except (OSError, ZoneFileError, wire.WireError) as exc:
        raise _fail(f"{path}: {exc}") from exc
    anchors = [rr for rr in zone.records if rr.rtype == wire.DS]
    if not anchors:
        raise _fail(f"{path}: no DS record")
    return anchors


def _child_ds(zone: Zone) -> list[bytes]:
    """DS records a parent would publish: one per SEP key in the zone's DNSKEY RRset."""
    out = []
    for rr in zone.rrset(zone.origin, wire.DNSKEY):
        if wire.parse_dnskey(rr.rdata).is_sep:
            out.append(wire.ds_rdata(zone.origin, rr.rdata))
    return out


def _parse_query(text: str) -> tuple[str, int]:
    parts = text.split()
    if not parts or len(parts) > 2:
        raise _fail(f"bad --query {text!r}, expected 'name [type]'")
    try:
        return wire.normalize_name(parts[0]), wire.type_number(parts[1] if len(parts) > 1 else "A")
    except wire.WireError as exc:
        raise _fail(str(exc)) from exc


def run_validate(
    zone: Zone, anchors: list[RR], now: int, queries: list[str], show_all: bool = False
) -> tuple[list[str], int]:
    """Validation report lines and the exit code (1 when anything is bogus)."""
    try:
        parent = build_parent(zone.origin, _child_ds(zone))
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    trust = establish_trust(parent, zone, anchors, now)
    anchor = wire.parse_ds(anchors[0].rdata)
    lines = [
        f"zone {zone.origin} validated at {format_iso(now)}",
        f"trust anchor: test. DS key tag {anchor.tag} algorithm {anchor.algorithm}",
        f"chain of trust: {trust.verdict}",
    ]
    bogus = trust.verdict.is_bogus
    results = validate_zone(trust, zone, now)
    lines += render_zone_results(results, show_all)
    bogus = bogus or any(r.verdict.is_bogus for r in results)
    for text in queries:
        name, rtype = _parse_query(text)
        verdict = validate_answer(trust, zone, name, rtype, now)
        lines.append(render_query(name, rtype, verdict))
        bogus = bogus or verdict.is_bogus
    return lines, 1 if bogus else 0


@app.command()
def validate(
    zone_file: Annotated[Path, typer.Argument(help="signed zone file for a child of test.")],
    anchor: Annotated[Path, typer.Option("--anchor", help="file with the DS trust anchor")],
    at: Annotated[str, typer.Option("--at", help="validation time, e.g. 2027-01-01T00:00:00Z")],
    query: Annotated[
        list[str] | None, typer.Option("--query", help="extra query, e.g. 'nope.example.test. A'")
    ] = None,
    show_all: Annotated[bool, typer.Option("--all", help="list secure RRsets too")] = False,
) -> None:
    """Validate the chain of trust and every RRset of a signed zone."""
    try:
        now = parse_iso(at)
    except ValueError as exc:
        raise _fail(f"bad --at {at!r}: {exc}") from exc
    lines, code = run_validate(
        _read_zone(zone_file), _read_anchors(anchor), now, query or [], show_all
    )
    typer.echo("\n".join(lines))
    raise typer.Exit(code)


def run_check(plan_text_or_path: Path | str) -> tuple[list[str], int]:
    try:
        plan = (
            load_plan(plan_text_or_path)
            if isinstance(plan_text_or_path, Path)
            else parse_plan(plan_text_or_path)
        )
    except (OSError, PlanError) as exc:
        raise _fail(str(exc)) from exc
    report = simulate(plan)
    fix = None
    if not report.safe:
        try:
            fix = repair(plan)
        except CannotRepair:
            fix = None
    return render_check(report, fix), (0 if report.safe else 1)


@app.command()
def check(plan_file: Annotated[Path, typer.Argument(help="YAML rollover plan")]) -> None:
    """Check a rollover plan at every critical instant; exit 1 if any instant can go bogus."""
    lines, code = run_check(plan_file)
    typer.echo("\n".join(lines))
    raise typer.Exit(code)


@app.command()
def timeline(
    method: Annotated[str, typer.Option("--method", help=" | ".join(METHODS))],
    dnskey_ttl: Annotated[int, typer.Option("--dnskey-ttl", min=1, help="DNSKEY TTL in seconds")],
    data_ttl: Annotated[int, typer.Option("--data-ttl", min=1, help="maximum data TTL in seconds")],
    ds_ttl: Annotated[int, typer.Option("--ds-ttl", min=1, help="DS TTL in seconds")],
    dprp: Annotated[int, typer.Option("--dprp", min=0, help="zone propagation delay")] = 0,
    dprp_parent: Annotated[
        int, typer.Option("--dprp-parent", min=0, help="parent propagation delay")
    ] = 0,
    algorithm: Annotated[
        int,
        typer.Option(
            "--algorithm", help=f"{ALG_ED25519} (Ed25519) or {ALG_ECDSAP256SHA256} (P-256)"
        ),
    ] = ALG_ED25519,
    start: Annotated[str, typer.Option("--start", help="plan start, ISO-8601")] = DEFAULT_START,
    output: Annotated[
        Path | None, typer.Option("--output", help="also write the plan as YAML")
    ] = None,
) -> None:
    """Print the RFC 7583 minimum timeline for a rollover method and verify it."""
    if method not in METHODS:
        raise _fail(f"unknown method {method!r}; choose one of {', '.join(METHODS)}")
    if algorithm not in (ALG_ED25519, ALG_ECDSAP256SHA256):
        raise _fail(f"unsupported algorithm {algorithm}")
    try:
        result = build(
            method, Params(dnskey_ttl, data_ttl, ds_ttl, dprp, dprp_parent), algorithm, start
        )
    except (ValueError, PlanError) as exc:
        raise _fail(str(exc)) from exc
    report = simulate(result.plan)
    typer.echo(f"{method}: RFC 7583 minimum timeline, zone re-signing instantaneous")
    typer.echo(format_table(result.plan))
    verdict = "safe" if report.safe else "UNSAFE"
    typer.echo(
        f"check: {verdict} at {len(report.instants)} critical instants "
        f"({report.combinations} cache combinations)"
    )
    if output is not None:
        output.write_text(dump_plan(result.plan), encoding="utf-8")
        typer.echo(f"wrote {output}")


@app.command("example")
def write_example(
    out_dir: Annotated[Path, typer.Argument(help="directory to write into")] = Path("examples"),
) -> None:
    """Regenerate the signed example zone, its trust anchor and the planted unsafe plan."""
    (out_dir / "plans").mkdir(parents=True, exist_ok=True)
    (out_dir / "example.test.zone").write_text(example.signed_zone_text(), encoding="utf-8")
    (out_dir / "anchor.ds").write_text(example.anchor_text(), encoding="utf-8")
    (out_dir / "plans" / "zsk-too-fast.yaml").write_text(example.ZSK_TOO_FAST, encoding="utf-8")
    typer.echo(f"wrote {out_dir}/example.test.zone, anchor.ds and plans/zsk-too-fast.yaml")


@app.command()
def demo() -> None:
    """Validate the example zone, then check the planted unsafe rollover and its repair."""
    now = parse_iso("2027-01-01T00:00:00Z")
    zone = example.signed_zone()
    lines, _ = run_validate(
        zone, [trust_anchor()], now, ["nope.example.test. A", "www.example.test. TXT"]
    )
    typer.echo("\n".join(lines))
    typer.echo("")
    check_lines, _ = run_check(example.ZSK_TOO_FAST)
    typer.echo("\n".join(check_lines))
    typer.echo("")
    result = build("double-ds", Params(86400, 3600, 172800, 300, 600))
    typer.echo("double-ds: RFC 7583 minimum timeline")
    typer.echo(format_table(result.plan))
