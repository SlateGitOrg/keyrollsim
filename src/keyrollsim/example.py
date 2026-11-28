"""The example zone ``example.test.``: records, seeded keys and the committed signed output."""

from __future__ import annotations

from .parent import trust_anchor
from .sign import ALG_ED25519, KSK_FLAGS, ZSK_FLAGS, SigningKey, sign_zone
from .timeutil import parse_iso
from .wire import RR
from .zonefile import Zone, parse_zone, serialise_zone

ORIGIN = "example.test."
KSK_SEED = 101
ZSK_SEED = 102
INCEPTION = parse_iso("2026-12-01T00:00:00Z")
EXPIRATION = parse_iso("2027-02-01T00:00:00Z")

UNSIGNED = """\
$ORIGIN example.test.
$TTL 3600
@        IN SOA ns1 hostmaster 2026120101 7200 900 1209600 3600
@        IN NS  ns1
@        IN NS  ns2
@        IN MX  10 mail
@        IN MX  20 mail2
@        IN TXT "v=spf1 mx -all"
ns1      IN A    192.0.2.53
ns1      IN AAAA 2001:db8::53
ns2      IN A    192.0.2.54
ns2      IN AAAA 2001:db8::54
www      IN A    192.0.2.10
www      IN A    192.0.2.11
www      IN AAAA 2001:db8::10
www      IN AAAA 2001:db8::11
mail     IN A    192.0.2.25
mail     IN AAAA 2001:db8::25
mail2    IN A    192.0.2.26
api      300 IN A 192.0.2.20
api      300 IN AAAA 2001:db8::20
app      IN A    192.0.2.21
docs     IN A    192.0.2.22
status   IN A    192.0.2.23
cdn      IN A    192.0.2.30
cdn      IN A    192.0.2.31
cdn      IN AAAA 2001:db8::30
git      IN A    192.0.2.40
ci       IN A    192.0.2.41
vpn      IN A    192.0.2.50
vpn      IN AAAA 2001:db8::50
_dmarc   IN TXT  "v=DMARC1; p=reject; rua=mailto:dmarc@example.test"
default._domainkey IN TXT ( "v=DKIM1; k=ed25519; "
                            "p=Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=" )
blog     IN A    192.0.2.60
blog     IN AAAA 2001:db8::60
shop     IN A    192.0.2.61
shop     IN AAAA 2001:db8::61
files    IN A    192.0.2.62
wiki     IN A    192.0.2.63
vpn      IN TXT  "vpn gateway, ed25519 only"
lab      IN NS   ns1
lab      IN NS   ns2
"""


ZSK_TOO_FAST = """\
name: zsk-too-fast
description: Pre-publish ZSK rollover that signs with the new key one hour after publishing it.
zone: example.test.
start: "2027-01-01T00:00:00Z"
query: www.example.test.
ttl: {dnskey: 86400, data: 3600, ds: 86400}
dprp: 300
dprp_parent: 600
keys:
  ksk: {role: ksk, algorithm: 15, seed: 11, initial: [published, signing, ds]}
  old-zsk: {role: zsk, algorithm: 15, seed: 21, initial: [published, signing]}
  new-zsk: {role: zsk, algorithm: 15, seed: 22, initial: []}
events:
  - {at: 0, action: publish-key, key: new-zsk}
  - {at: 3600, action: start-signing, key: new-zsk}
  - {at: 3600, action: stop-signing, key: old-zsk}
  - {at: 7200, action: remove-key, key: old-zsk}
"""


def keys() -> tuple[SigningKey, SigningKey]:
    return (
        SigningKey.from_seed(ALG_ED25519, KSK_SEED, KSK_FLAGS),
        SigningKey.from_seed(ALG_ED25519, ZSK_SEED, ZSK_FLAGS),
    )


def unsigned_zone() -> Zone:
    return parse_zone(UNSIGNED)


def signed_zone() -> Zone:
    ksk, zsk = keys()
    return sign_zone(unsigned_zone(), [ksk], [zsk], INCEPTION, EXPIRATION)


def signed_zone_text() -> str:
    return serialise_zone(signed_zone())


def anchor_text() -> str:
    from .wire import type_name
    from .zonefile import rdata_to_text

    rr: RR = trust_anchor()
    return (
        "; Trust anchor for the synthetic test. zone (SHA-256 DS of its key-signing key)\n"
        f"{rr.name} {rr.ttl} IN {type_name(rr.rtype)} {rdata_to_text(rr.rtype, rr.rdata)}\n"
    )
