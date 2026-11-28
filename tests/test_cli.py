from __future__ import annotations

import pytest
from conftest import EXAMPLES, clean
from typer.testing import CliRunner

from keyrollsim import example
from keyrollsim.cli import app

runner = CliRunner()
ZONE = str(EXAMPLES / "example.test.zone")
ANCHOR = str(EXAMPLES / "anchor.ds")
PLANS = EXAMPLES / "plans"


def run(*args):
    result = runner.invoke(app, [str(a) for a in args], env={"COLUMNS": "80", "NO_COLOR": "1"})
    return result.exit_code, clean(result.output)


def test_check_unsafe_plan_exits_1_and_prints_first_unsafe_instant_in_utc():
    code, out = run("check", PLANS / "zsk-too-fast.yaml")
    assert code == 1
    assert "UNSAFE" in out
    assert "first bogus instant: 2027-01-01T01:00:00Z (t=3600 s)" in out
    assert "no RRSIG by a key in the DNSKEY set" in out
    assert "earliest safe time for the step at t=3600: t=86700 (2027-01-02T00:05:00Z)" in out


@pytest.mark.parametrize("plan", ["zsk-prepublish.yaml", "ksk-double-ds.yaml"])
def test_check_safe_plans_exit_0(plan):
    code, out = run("check", PLANS / plan)
    assert code == 0
    assert "SAFE: every combination of cached versions validates at every instant" in out


def test_check_rejects_a_plan_that_signs_with_an_unpublished_key(tmp_path):
    bad = (
        (PLANS / "zsk-too-fast.yaml")
        .read_text()
        .replace("  - {at: 0, action: publish-key, key: new-zsk}\n", "")
    )
    path = tmp_path / "bad.yaml"
    path.write_text(bad)
    code, out = run("check", path)
    assert code == 2
    assert "events[0] (t=3600 start-signing new-zsk)" in out and "not published" in out


def test_check_missing_file_exits_2():
    code, out = run("check", "/nonexistent/plan.yaml")
    assert code == 2 and out.startswith("error:")


def test_validate_example_zone_is_secure_with_one_insecure_delegation():
    code, out = run("validate", ZONE, "--anchor", ANCHOR, "--at", "2027-01-01T00:00:00Z")
    assert code == 0
    assert "chain of trust: secure" in out
    assert "insecure lab.example.test. NS" in out
    assert "summary: 55 secure, 1 insecure, 0 bogus RRsets" in out


def test_validate_queries_report_nxdomain_and_nodata():
    code, out = run(
        "validate",
        ZONE,
        "--anchor",
        ANCHOR,
        "--at",
        "2027-01-01T00:00:00Z",
        "--query",
        "nope.example.test. A",
        "--query",
        "www.example.test. TXT",
    )
    assert code == 0
    assert "query nope.example.test. A: secure (NXDOMAIN proven by NSEC)" in out
    assert "query www.example.test. TXT: secure (NODATA proven by NSEC)" in out


def test_validate_after_expiry_exits_1_with_the_reason():
    code, out = run("validate", ZONE, "--anchor", ANCHOR, "--at", "2027-03-01T00:00:00Z")
    assert code == 1
    assert "chain of trust: bogus (DNSKEY RRset: signature expired)" in out


def test_validate_all_lists_secure_rrsets_too():
    _, out = run("validate", ZONE, "--anchor", ANCHOR, "--at", "2027-01-01T00:00:00Z", "--all")
    assert "secure www.example.test. A" in out and "secure example.test. DNSKEY" in out


def test_validate_rejects_bad_time_and_bad_anchor(tmp_path):
    code, out = run("validate", ZONE, "--anchor", ANCHOR, "--at", "yesterday")
    assert code == 2 and "bad --at" in out
    empty = tmp_path / "anchor.ds"
    empty.write_text("; nothing\n")
    code, out = run("validate", ZONE, "--anchor", empty, "--at", "2027-01-01T00:00:00Z")
    assert code == 2 and "no DS record" in out


def test_timeline_prints_table_and_verifies_it(tmp_path):
    out_file = tmp_path / "plan.yaml"
    code, out = run(
        "timeline",
        "--method",
        "double-ds",
        "--dnskey-ttl",
        "3600",
        "--data-ttl",
        "1800",
        "--ds-ttl",
        "7200",
        "--dprp",
        "300",
        "--dprp-parent",
        "600",
        "--output",
        out_file,
    )
    assert code == 0
    assert "7800 2027-01-01T02:10:00Z start-signing new-ksk" in out
    assert "11700 2027-01-01T03:15:00Z remove-ds old-ksk" in out
    assert "check: safe at" in out
    assert "name: double-ds" in out_file.read_text()


def test_timeline_unknown_method_exits_2():
    code, out = run(
        "timeline", "--method", "nope", "--dnskey-ttl", "1", "--data-ttl", "1", "--ds-ttl", "1"
    )
    assert code == 2 and "unknown method" in out


def test_example_command_regenerates_the_committed_files(tmp_path):
    code, _ = run("example", tmp_path)
    assert code == 0
    for name in ("example.test.zone", "anchor.ds", "plans/zsk-too-fast.yaml"):
        assert (tmp_path / name).read_text() == (EXAMPLES / name).read_text()


def test_demo_runs_end_to_end():
    code, out = run("demo")
    assert code == 0
    assert "NXDOMAIN proven by NSEC" in out and "UNSAFE" in out
    assert "double-ds: RFC 7583 minimum timeline" in out


def test_embedded_plan_matches_the_committed_file():
    assert example.ZSK_TOO_FAST == (PLANS / "zsk-too-fast.yaml").read_text()


def test_no_arguments_prints_help():
    code, out = run()
    assert "validate" in out and "timeline" in out
