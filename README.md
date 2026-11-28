# keyrollsim

[![CI](https://github.com/SlateGitOrg/keyrollsim/actions/workflows/ci.yml/badge.svg)](https://github.com/SlateGitOrg/keyrollsim/actions/workflows/ci.yml)

![keyrollsim](assets/hero.png)

keyrollsim is a DNSSEC validator and key-rollover checker. The validator walks the chain of trust from a trust anchor through a synthetic `test.` parent to `example.test.` with real Ed25519 and ECDSA P-256 signature checks. The checker takes a rollover plan, works out every version of the DS, DNSKEY and data RRsets a resolver may still hold in its cache at each critical instant, builds each combination with the signer and validates it with the same validator. It shows that the RFC 7583 minimum timeline is tight: move one step one second earlier and some cache state goes bogus.

## The problem

A managed DNS provider rolls zone-signing keys monthly and key-signing keys yearly for thousands of customer zones. A rollover step taken before the old DNSKEY RRset, signatures or DS record have aged out of resolver caches makes the zone bogus for every validating resolver, and customers see SERVFAIL. Zone checkers validate the zone as it is now, not the transition, so an operator cannot tell before executing a plan whether any instant of it is unsafe given the TTLs and the propagation delay. keyrollsim answers that question for a plan before it runs.

## How it works

```mermaid
flowchart LR
    Z[Zone file<br/>example.test.] --> S[Signer<br/>Ed25519 / P-256]
    K[Seeded keys] --> S
    P[Rollover plan<br/>YAML events, TTLs,<br/>Dprp and DprpP] --> C[Cache simulator<br/>versions and windows]
    T[RFC 7583<br/>calculator] -->|emits plans| P
    C -->|each critical instant:<br/>every DS x DNSKEY x data<br/>version combination| S
    S -->|materialised<br/>zone versions| V[Validator<br/>chain of trust]
    A[Trust anchor DS<br/>for test.] --> V
    V -->|secure / insecure / bogus<br/>with reason| C
    C --> R[Report<br/>safe, or first bogus instant<br/>and the combination]
```

* `wire` encodes names and records, canonical form and ordering (RFC 4034 section 6), key tags and SHA-256 DS digests.
* `zonefile` parses and writes a master-file subset (`$ORIGIN`, `$TTL`, relative names, SOA, NS, A, AAAA, MX, TXT, DS, DNSKEY, RRSIG, NSEC).
* `sign` signs zones with Ed25519 (algorithm 15) or ECDSA P-256 (algorithm 13), builds the NSEC chain and verifies RRSIGs. Keys come from seed integers and both algorithms sign deterministically, so a signed zone regenerates byte for byte.
* `validate` checks DS to DNSKEY, the DNSKEY RRset signature, data signatures and NSEC proofs for NXDOMAIN, NODATA and insecure delegations. Reasons are `no matching DS`, `signature expired`, `signature not yet valid`, `no RRSIG by a key in the DNSKEY set`, `signature does not verify` and `NSEC does not cover`.
* `plan` reads YAML plans and rejects impossible events, for example signing with a key that is not published.
* `cachesim` applies the cache rule: version `v` of an RRset may be in some resolver's cache at time `t` if and only if `publish(v) <= t < superseded(v) + Dprp + TTL` (`DprpP` and the DS TTL for DS versions). At every interval start it enumerates all combinations of possibly cached versions, materialises them and validates each one.
* `timeline` computes the RFC 7583 minimum timelines for ZSK pre-publish, ZSK double-signature and KSK double-DS, with zone re-signing assumed instantaneous, and emits them as plans.

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

keyrollsim validate examples/example.test.zone --anchor examples/anchor.ds \
    --at 2027-01-01T00:00:00Z --query "nope.example.test. A"
keyrollsim check examples/plans/zsk-too-fast.yaml          # exits 1
keyrollsim check examples/plans/zsk-prepublish.yaml        # exits 0
keyrollsim timeline --method double-ds --dnskey-ttl 86400 --data-ttl 3600 \
    --ds-ttl 172800 --dprp 300 --dprp-parent 600
keyrollsim demo
keyrollsim example examples                                # regenerate the committed files
pytest -q
```

Plan format (see `examples/plans/`): `ttl` (`dnskey`, `data` as the maximum data TTL, `ds`), `dprp` and `dprp_parent`, `keys` with a role (`ksk` or `zsk`), algorithm, seed and initial state, and `events` with `at` in seconds and one of `publish-key`, `start-signing`, `stop-signing`, `remove-key`, `add-ds`, `remove-ds`. Events with the same `at` apply together, in the order written.

## Example output

`keyrollsim check examples/plans/zsk-too-fast.yaml` (exit status 1):

```text
plan zsk-too-fast: zone example.test., start 2027-01-01T00:00:00Z
4 events, 6 critical instants, 18 cache combinations validated
UNSAFE
first bogus instant: 2027-01-01T01:00:00Z (t=3600 s)
  1 of 4 cache combinations fail there
  a resolver may hold:
    DS v0 [ksk]  (initial, never superseded)
    DNSKEY v0 [ksk, old-zsk] signed by [ksk]  (superseded at t=0, may stay cached until t=86700)
    data v1 signed by [new-zsk]  (current)
    verdict: bogus (no RRSIG by a key in the DNSKEY set)
earliest safe time for the step at t=3600: t=86700 (2027-01-02T00:05:00Z), 83100 s later
repaired schedule (each step delayed as little as possible):
  t (s)  UTC                   action         key
  -----  --------------------  -------------  -------
      0  2027-01-01T00:00:00Z  publish-key    new-zsk
  86700  2027-01-02T00:05:00Z  start-signing  new-zsk
  86700  2027-01-02T00:05:00Z  stop-signing   old-zsk
  90600  2027-01-02T01:10:00Z  remove-key     old-zsk
```

The plan publishes the new ZSK at t=0 and signs with it at t=3600, but the DNSKEY TTL is a day. A resolver that cached the DNSKEY RRset just before the publication holds a version without the new key until `Dprp + TTL = 300 + 86400 = 86700` seconds, and it validates data signed only by the new key as bogus.

`keyrollsim timeline --method double-ds --dnskey-ttl 86400 --data-ttl 3600 --ds-ttl 172800 --dprp 300 --dprp-parent 600`:

```text
double-ds: RFC 7583 minimum timeline, zone re-signing instantaneous
 t (s)  UTC                   action         key
------  --------------------  -------------  -------
     0  2027-01-01T00:00:00Z  add-ds         new-ksk
173400  2027-01-03T00:10:00Z  publish-key    new-ksk
173400  2027-01-03T00:10:00Z  start-signing  new-ksk
173400  2027-01-03T00:10:00Z  stop-signing   old-ksk
173400  2027-01-03T00:10:00Z  remove-key     old-ksk
260100  2027-01-04T00:15:00Z  remove-ds      old-ksk
check: safe at 4 critical instants (7 cache combinations)
```

`keyrollsim validate examples/example.test.zone --anchor examples/anchor.ds --at 2027-01-01T00:00:00Z --query "nope.example.test. A"` (secure RRsets are listed with `--all`):

```text
zone example.test. validated at 2027-01-01T00:00:00Z
trust anchor: test. DS key tag 2834 algorithm 15
chain of trust: secure (DS matches a signing key)
  insecure  lab.example.test. NS  no DS at the delegation (signed NSEC proves it)
summary: 55 secure, 1 insecure, 0 bogus RRsets
query nope.example.test. A: secure (NXDOMAIN proven by NSEC)
```

All keys, zones and plans are synthetic. `example.test.` uses the reserved `.test` TLD, about 40 records (SOA, NS, A, AAAA, MX, TXT and an unsigned delegation `lab.example.test.`) and keys derived from seed integers.

## Design decisions

* **Enumerate cache states, do not model one resolver.** A rollover is safe only if every legitimate combination of cached DS, DNSKEY and data versions validates. The simulator takes the full product of the versions allowed by the cache rule at each instant, which is small (at most 6 combinations at one instant over the example plans) but exhaustive.
* **Verdicts come from real signature checks.** Each combination is materialised: the signer produces the DNSKEY RRset with its KSK signatures, the data RRset with its ZSK signatures and the parent's DS RRset, and the validator verifies them. There is no table of timing rules to get wrong. The validator is differential-tested against `dns.dnssec.validate` from dnspython (a dev dependency) on 60 generated zones with random tamperings.
* **Critical instants are every interval start.** Event times and the moments a superseded version leaves every cache. Between two such instants the set of possible cache states does not change.
* **Deterministic everything.** Keys derive from seed integers, Ed25519 is deterministic and ECDSA uses deterministic nonces (RFC 6979), so `examples/example.test.zone` regenerates byte for byte and a test checks it. The parent zone `test.` is rebuilt from fixed seeded keys on demand.
* **Repair is a minimal delay.** For the first unsafe step, `check` finds the smallest delay of that step and everything after it that makes the step safe (exponential then binary search over whole seconds, assuming a longer delay never hurts) and repeats until the whole plan is safe.
* **Scope limits.** NSEC only (no NSEC3), no wildcard expansion, one data RRset per plan (`query`, type A), instantaneous re-signing, and the plan check does not model RRSIG expiry (plan signatures are valid for ten years either side). Signature expiry is covered by `validate --at`.

## Testing

`pytest -q` runs 180 tests offline in a few seconds. They cover the following.

* Wire formats against RFC 4034 vectors (key tag 60485, canonical name order) and against `dns.dnssec.key_id` and `make_ds`.
* Canonical RRset ordering and signature verification under shuffling (Hypothesis).
* Byte-for-byte regeneration of the committed zone.
* Validator verdicts and reasons for expired, not-yet-valid, mismatched-DS, wrong-key-tag, flipped-byte and broken-NSEC zones.
* The cache simulator on the planted unsafe plan: first bogus instant t=3600, safe signing time t=86700.
* Tightness of all three RFC 7583 timelines for both algorithms: each is safe at every critical instant and moving any constrained step one second earlier is bogus.
* The CLI, with ANSI codes stripped and whitespace collapsed before comparing output.

## Project layout

```text
src/keyrollsim/
  wire.py        names, records, canonical form, key tags, DS digests, type bit maps
  zonefile.py    master-file parser and serialiser, Zone
  sign.py        keys from seeds, RRSIG signing and verification, zone signer, NSEC chain
  parent.py      synthetic test. zone and trust anchor
  validate.py    chain of trust, RRset, NSEC and delegation validation
  plan.py        YAML plans, event validation, state replay
  cachesim.py    cache model, combination enumeration, repair
  timeline.py    RFC 7583 minimum timelines
  render.py      plain-text reports
  example.py     example.test. zone data and the planted unsafe plan
  cli.py         validate, check, timeline, example, demo
examples/        signed zone, trust anchor, plans (one unsafe, two safe)
tests/           pytest suite
```

## License

MIT, see `LICENSE`.
