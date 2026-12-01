# DMVPN pack (Cisco IOS XE: mGRE · NHRP · IKEv2/IPsec): design

Status: approved, waiting for the owner (tab placement, routing protocol) · 2026-12-01 · branch `dmvpn`

## Intent and why

DMVPN is still the most deployed Cisco WAN overlay and a CCIE Enterprise and Security blueprint topic, and it is hard because three planes interlock and none of them is visible: NHRP (registration, resolution, redirect), the routing protocol over the tunnel (whose next hop and summary decide whether spoke to spoke can ever work), and IPsec (which wraps everything, including NHRP and the routing hellos). Engineers ask the same questions: why does the first spoke-to-spoke packet go through the hub, what is the difference between Phase 2 and Phase 3, why does a summary at the hub break Phase 2 but not Phase 3, why 1400 and 1360, and why does "IPsec down" show up as "no route". A packet walk with the exact header stack per step and one IOS XE command per step answers all of them.

## Goals

- New technology **DMVPN** (vendor Cisco, IOS XE 17.x on ISR/Catalyst 8000), own pack `tech/dmvpn/` (config, model, packs, pack, tests). No core change.
- **Lab (sample ACME-DMVPN):** Hub-1 (Tunnel0 10.0.0.1/24, NBMA 203.0.113.1, DC LAN 10.10.10.0/24, Server-1 10.10.10.10), Spoke-1 (10.0.0.11, NBMA 198.51.100.11, LAN 192.168.1.0/24, PC-1 .10), Spoke-2 (10.0.0.12, NBMA 192.0.2.12, LAN 192.168.2.0/24, PC-2 .10); one underlay, Internet. Tunnel0 on every router: `tunnel source GigabitEthernet0/1`, `tunnel mode gre multipoint`, `tunnel vrf INET` (front-door VRF), `ip nhrp network-id 1`, `ip mtu 1400`, `ip tcp adjust-mss 1360`, `tunnel protection ipsec profile DMVPN`. Hub: `ip nhrp map multicast dynamic`, `ip nhrp redirect`. Spokes: `ip nhrp nhs 10.0.0.1 nbma 203.0.113.1 multicast`, `ip nhrp shortcut`. Optional `tunnel key` (GRE 8 bytes instead of 4).
- **Crypto:** IKEv2 (proposal AES-GCM-256, PRF SHA-384, group 19; keyring `peer ANY address 0.0.0.0 0.0.0.0` PSK; profile `match fvrf INET`, `match identity remote address 0.0.0.0`), transform set `esp-gcm 256`, `mode transport` (sample) or `mode tunnel`; `esp-aes 256 esp-sha256-hmac` also supported for the size arithmetic.
- **Routing:** EIGRP named mode over Tunnel0. Sample = **Phase 3**: the hub advertises the DC LAN and a summary 192.168.0.0/16 to the spokes (`summary-address` under `af-interface Tunnel0`, a Null0 discard route on the hub). The spoke RIB is *derived* from the design knobs (summary, `no next-hop-self`, `no split-horizon`), not stored, so the Phase 2 comparison is the same lab with other knobs.
- **Walk (step IDs):**
  - Direct (spoke ↔ hub, or a shortcut that exists): `ingress → lookup → nhrp → encap → crypto → transit → decrypt → decap → deliver`.
  - Via the hub: `… crypto → transit → hub-decrypt → hub → hub-encrypt → transit-2 (via) → decrypt → decap → deliver`. `hub` does the inner route lookup and the NHRP lookup for the next hop; in Phase 3 it notices the packet leaves the same NHRP network it came in on and sends an **NHRP redirect** (traffic indication) to Spoke-1 (badge "NHRP redirect → Spoke-1"); the inner TTL drops one more time there.
  - `lookup`: the RIB entry (EIGRP `D` 90, the summary, or the NHRP route `H` AD 250 for a shortcut) and its next hop, a tunnel IP. `nhrp`: tunnel IP → NBMA from the cache (static NHS mapping, dynamic from registration, or a resolution reply). `encap`: GRE header plus a delivery header with the NBMA addresses (protocol 47); TCP MSS clamp explained. `crypto`: ESP inserted, outer protocol 47 → 50, SPI of the SA to that peer.
  - Phase 3 shortcut (`flow.shortcut`): `lookup` hits `H 192.168.2.0/24 [250/1] via 10.0.0.12` (more specific than the summary), `nhrp` the dynamic entry from the resolution reply, the SA is the spoke-to-spoke one. The step prose tells the resolution story in order: redirect → resolution request for the destination host via the hub → IKEv2 to the other spoke → resolution reply (the /24) direct → H route.
  - Phase 2 (`flow.phase2`: no summary, `no next-hop-self`, `no split-horizon`, no redirect/shortcut): `lookup` gives `192.168.2.0/24 via 10.0.0.12`; first packet: NHRP miss for 10.0.0.12, resolution request to the NHS, the packet is forwarded to the NHS meanwhile (via hub, badge "resolving 10.0.0.12"); with `shortcut`, direct. `flow.phase2Summary`: Phase 2 with the summary kept → the next hop is always the hub, never spoke to spoke (delivered, explained).
- **Faults** (the "Fault" select, `flow.unavailableSpine`, precedent `es-link:` in EVPN): `nhrp:spoke2` (registration rejected, NHRP authentication mismatch), `ike:spoke1` (IKEv2 to the hub fails, NO_PROPOSAL_CHOSEN), `ike:spoke1-spoke2` (UDP 500/4500 between the spokes blocked). Each ends where IOS XE really fails, with the cause chain:
  - Spoke-2 not registered → the hub has no NHRP entry and no multicast mapping for it → no EIGRP adjacency → PC-1 → PC-2 hits the hub's summary discard route: `stop` on the hub, "via Null0".
  - IKEv2 to the hub down → GRE (NHRP registration and EIGRP hellos ride inside IPsec) never passes → no neighbor → Spoke-1 has no route to 10.10.10.10 in the global table (the default route lives in fVRF INET): `stop` on `lookup`.
  - Spoke-to-spoke IKEv2 blocked with the shortcut asked for → the resolution reply never arrives, no H route → delivered via the hub (badge "no shortcut").
- **MTU** (`flow.size`, inner IP total length, default 1400; `flow.df`, default true): size > `ip mtu` with DF → `encap` with `drop:true`, ICMP type 3 code 4 (next-hop MTU 1400) back to the sender. Size arithmetic in the x-ray and in the `crypto` facts ("1460 ≤ 1500 underlay MTU: no fragmentation after encryption").
- **X-ray** (exact lengths, outermost first). Layer IDs: `outer-ip`, `esp`, `gre-ip` (tunnel mode only), `gre`, `ip`, `l4`, `esp-trailer`. Sample (1400-byte TCP segment, MSS 1360, GCM, transport mode, no key):

  | Layer | Bytes | Fields |
  | --- | --- | --- |
  | Outer IP | 20 | NBMA src → dst, protocol 47 → 50 at `crypto`, total length 1424 → 1460 |
  | ESP header + IV | 8 + 8 | SPI (≈), sequence (≈); enc starts after it |
  | GRE | 4 | protocol type 0x0800 (key: +4) |
  | Inner IP | 20 | 192.168.1.10 → 10.10.10.10, TTL, total length 1400 |
  | TCP | 20 + 1360 | ports, MSS note |
  | ESP trailer + ICV | 2 pad + 2 + 16 | padding to a 4-byte boundary for GCM (16-byte block for CBC, ICV 16 for SHA-256) |

  Tunnel mode adds a 20-byte `gre-ip` inside ESP (1480). 1400 is the conservative Cisco value: it leaves room for CBC padding, tunnel mode and NAT-T (+8) under 1500; 1360 = 1400 − 20 (IP) − 20 (TCP).
- **Commands** (one per step, IOS XE): `show ip interface GigabitEthernet0/0`, `show ip route 192.168.2.10`, `show ip route nhrp`, `show ip nhrp 10.0.0.12`, `show dmvpn detail`, `show ip nhrp nhs detail`, `show interfaces Tunnel0`, `show ip interface Tunnel0 | include MTU`, `show crypto ipsec sa peer 203.0.113.1`, `show crypto ikev2 sa remote 203.0.113.1`, `show ip route vrf INET 203.0.113.1`, `show ip nhrp traffic interface Tunnel0`, `show ip eigrp neighbors`, `show ip arp 192.168.2.10`. ≈ marks illustrative output values (SPIs, sequence numbers, NHRP expiry).
- **Use cases:** Hub and spoke (PC-1 → Server-1, Server-1 → PC-1 with the hub's dynamic NHRP entry), Phase 3 (first packet via hub + redirect, shortcut), Phase 2 (first packet, resolved, summary kept), Failures (Spoke-2 not registered, IKEv2 to hub down, spoke-to-spoke IKEv2 blocked, 1500-byte DF packet).

## Non-goals (v1)

Dual hub / dual cloud, hierarchical (Phase 3 multi-level) DMVPN, spokes behind NAT (NAT-T shown only as +8 bytes in prose), BGP over DMVPN (later, same derived-RIB approach), per-tunnel QoS, multicast, IPv6 overlay or underlay, DMVPN per VRF (more than one overlay VRF), IKEv1/ISAKMP, certificates/PKI, GETVPN, FlexVPN, fragmentation of non-DF packets (explained on the drop step, not walked), the resolution exchange as its own animated control-plane run.

## Anti-goals (what a CCIE would call wrong)

- Saying the first spoke-to-spoke packet in Phase 3 is "dropped while NHRP resolves": it is forwarded by the hub.
- Resolving the destination's **tunnel IP** in Phase 3 (that is Phase 2): Phase 3 resolves the destination host and the reply returns the prefix.
- A shortcut that replaces the summary route: the H route is a more specific route (or a next-hop override `%` when the prefixes are equal), the summary stays.
- ESP outside a separate GRE IP header in transport mode, or GRE addresses that are tunnel IPs: the delivery header carries the NBMA addresses, ESP sits between it and GRE, protocol 47 becomes 50.
- NHRP or EIGRP shown in the clear: with tunnel protection they are inside ESP, which is why IKE failure removes the routes.
- Any header size that is not arithmetic from the transform set; "MSS 1360" presented as a setting of the host.
- An IPsec "policy" step: DMVPN tunnel protection has no crypto ACL; the profile protects all GRE to every peer.

## Approach

- **A. Own pack `tech/dmvpn/`, tab "DMVPN" (recommended).** Its own config shape (routers with NBMA/tunnel IPs, NHRP, IKEv2, EIGRP knobs), no controller, no shared lab with any other pack. Reuses the patterns: routers laid out as leaves and the Internet as the one spine (`layout.fabric([hub, ...spokes], ["inet"], focus)`, hub always in focus, `role` → `node.tag`), `transit`/`transit-2` with `via` on the transport, `hop` not needed, `badge` on `hub`, `drop:true` on drops, `PacketXray.walk`, `checkFor` next to `packetsFor`, Phase 2/3 as checkbox options like Fortinet's `shortcut`.
- B. A flavor of Cisco SD-WAN (`SD-WAN ▾ Catalyst SD-WAN · DMVPN`). Rejected for v1: flavors share one lab by design and nothing in the SD-WAN config (TLOCs, OMP, vSmart) applies; it would also touch the SD-WAN pack registration and risk its goldens. Can be revisited as a menu entry pointing at the separate pack if the owner prefers fewer tabs.
- C. A flavor of Campus Routing. Rejected: different lab (WAN, crypto), and Campus is LAN-centred.
- Phase 3 as the lab and Phase 2 as an option (derived RIB) rather than two labs: one sample, one set of IDs, and the comparison is exactly the knobs a CCIE changes.

## Validation

Goldens per preset (step IDs, outcome, key facts, x-ray lengths per step) matching a README "DMVPN" table; config validation tests (tunnel IPs in one subnet, unique NBMA, NHS = hub tunnel IP and NBMA, MSS ≤ ip mtu − 40 note, transform set known); `core/contract.test.js` picks the pack up; every other pack's goldens unchanged; browser 1440/1024/390 with 0 console errors; CCIE Enterprise + Security review of prose, commands and sizes; merge and push on the owner's go.

## Left to the builder

- Exact prose and badges; how the faults appear in the select labels.
- Whether the mGRE overlay is drawn as `{kind:"control"}` links hub ↔ spokes and the installed shortcut as `{kind:"peer", label:"shortcut"}` (existing link styles only).
- Illustrative SPI/sequence values (deterministic, ≈) and the EIGRP metrics in facts (≈).
- Whether `flowFacts` shows design (Phase 3/2), shortcut state and size/DF, or only what the headers do not carry.

## Owner decisions (2026-12-01)

- Own tab "DMVPN" (vendor Cisco).
- Routing over the tunnel in v1: EIGRP.
- Dual hub, NAT-T and IKEv1: non-goals for v1.
