# Juniper Junos for MPLS (every flavor): design

Status: approved · 2026-12-01 · branch `mpls-junos`

## Intent and why

Juniper has the strongest installed base in service-provider cores (MX, PTX), yet the Juniper vendor in the header lists only VXLAN EVPN. The MPLS tab (L3VPN + SR, SR-TE + TI-LFA, RSVP-TE + FRR, L2VPN) already speaks IOS XR and EOS over one lab, so a third dialect reaches SP engineers who never touch Cisco. Junos differs from IOS XR in more than words: BGP resolves VPN next hops in `inet.3`, LDP uses ordered control, RSVP LSPs land in `inet.3` without autoroute, facility bypass and `fast-reroute` are different mechanisms, and the control word is on by default. The dialect must teach those differences, not translate commands.

## Goals

1. **Dialect `junos`** ("Juniper Junos", vendor "Juniper") over all four flavors; the header's Juniper lists VXLAN EVPN and MPLS. Same lab, presets and step IDs; Junos words, one Junos operational command per step, Junos use-case texts, verify lines and notes.
2. **Junos naming** (in `MplsDialects`, like EOS): logical interfaces always carry a unit (Gi0/0/0/1 → `ge-0/0/1.0`, Gi0/0/0/4.100 → `ge-0/0/4.100`, Gi0/0/1/2 → `ge-0/1/2.0`, TenGigE → `xe-`, 25/40/100/400G → `et-`, Bundle-Ether10 → `ae10.0`); `lo0.0`; VRFs as routing instances (`CUST-A.inet.0`); LSPs by name (`tunnel-te1` → `PE1-to-PE2`).
3. **Where Junos really differs, per flavor:**
   - **L3VPN + SR.** VPN routes sit in `bgp.l3vpn.0` and resolve their protocol next hop in `inet.3` only: no LSP means the route is hidden (Unusable next hop) and never active in `CUST-A.inet.0`, so the PE drops at the ingress (no-sid, pe2-down: words). LDP uses ordered control, so a hole in LDP leaves no binding upstream: the `ldp-broken` walk stops at the ingress PE (no `inet.3` route, route hidden) instead of IOS XR's Unlabelled hop (the one **model branch**, guarded on `dialect==="junos"`). `inet.3` preference LDP/9 beats L-ISIS/14 by default ≈. Label allocation: the default is per-next-hop (the lab's `per-prefix`, one label per CE), `per-vrf` is `vrf-table-label` (label → `lsi` interface → IP lookup). PHP by default; explicit-null with `protocols mpls explicit-null` (LDP, RSVP) or `source-packet-routing explicit-null` (SR). TTL propagates unless `no-propagate-ttl`. `mpls.0` lists a label and its `(S=0)` twin. A PE keeps only VPN routes some `vrf-import` accepts (`keep all` changes that). SRGB is configured (`srgb start-label 16000 index-range 8000`); dynamic labels come from the Junos pool (typically 299776 and up on MX ≈); the twin keeps the lab's values. Commands: `show route instance`, `show route table CUST-A.inet.0`, `show route table bgp.l3vpn.0 … hidden extensive`, `show route table inet.3`, `show ldp database`, `show route table mpls.0 label`, `show route forwarding-table vpn … extensive`, `show arp vpn`.
   - **SR-TE + TI-LFA.** Policies are `source-packet-routing source-routing-path` LSPs over a `segment-list` (`show spring-traffic-engineering lsp detail`); colored VPN routes resolve over `inetcolor.0` (`resolution rib bgp.l3vpn.0 resolution-ribs [inetcolor.0 inet.3]` or transport classes, by release ≈); a binding SID comes from the static label range ≈. TI-LFA is `post-convergence-lfa` (with `node-protection`) per IS-IS interface plus `backup-spf-options use-post-convergence-lfa`, and backups reach the PFE only with a per-packet load-balance export policy in `routing-options forwarding-table` (stated in notes and on the repair step). Commands: `show isis backup coverage`, `show isis backup label-switched-path`, `show route table mpls.0 label … extensive` (backup next hop, weight 0xf000 ≈).
   - **RSVP-TE + FRR.** Every RSVP LSP to the BGP next hop is installed in `inet.3` (RSVP/7) and BGP uses it with no extra knob: the lab's `autoroute:true` is the Junos default, `autoroute:false` reads as `no-install-to-address` (same walk, words only); `traffic-engineering shortcuts` matter only for `inet.0`. Lab `frr:"link"` ↔ `link-protection` on the LSP, `frr:"node"` ↔ `node-link-protection`, both needing `link-protection` on the PLR's RSVP interfaces for automatic bypasses (facility backup, `Bypass->…` ≈). Junos `fast-reroute` is one-to-one detours: named in the notes as a different mechanism, not walked. Make-before-break needs `adaptive` (SE style) ≈. Commands: `show mpls lsp ingress extensive`, `show rsvp session transit detail`, `show mpls lsp bypass`, `show route table mpls.0 label`.
   - **L2VPN.** VPWS is `protocols l2circuit` (neighbor, interface, `virtual-circuit-id`) over ACs with `encapsulation vlan-ccc` (sub-interface) or `ethernet-ccc` (port); `show l2circuit connections … extensive`; an MTU mismatch is status `MM`, fixed with `mtu` or `ignore-mtu-mismatch`. The control word is on by default on Junos (off on IOS XR): the lab's `controlWord` still decides, and the words name `no-control-word` when it is false. LDP-signalled VPLS (FEC 128) exists on Junos (`instance-type vpls`, `vpls-id`, `neighbor`, `no-tunnel-services`), so every VPLS case stays available (unlike EOS); split horizon is the default mesh group; there is no bridge group. Commands: `show vpls connections instance`, `show vpls mac-table instance`.
4. **Leak test:** no IOS XR, EOS or NX-OS word in any Junos text (walks, use cases, notes, options, labels), on presets and on an off-preset sweep.

## Non-goals

BGP-signalled VPLS and BGP L2VPN (Kompella), EVPN-MPLS, one-to-one detours, LDP-over-RSVP and LDP tunneling, `traffic-engineering shortcuts` for `inet.0` traffic, Junos label values (the lab's stay), Junos Evolved/PTX differences, per-release syntax, configuration-mode walkthroughs, SRv6, Flex-Algo.

## Anti-goals (what a JNCIE-SP would call wrong)

A VPN route resolved in `inet.0`, or installed and then dropped by a P router when no LSP exists; an "Unlabelled" hop on Junos LDP; autoroute (or any knob) needed for VPN traffic over RSVP; facility bypass called `fast-reroute`; per-prefix VPN labels as the Junos default; TI-LFA backups in the PFE without the load-balance export policy; IOS XR label ranges (24000) presented as Junos defaults; control word off presented as the Junos default; interfaces without a unit; `show mpls forwarding`, `show running-config`, `Loopback0`, `vrf forwarding`, `pw-id`, `xconnect` or `bridge group` in Junos text; VPLS unavailable on Junos.

## Approach

- **A (chosen): a third dialect in the existing walks.** `MplsDialects.picker(dialect)` replaces each file's `dx` with `dx(xr, eos, junos)` (a missing Junos text yields a marker the leak test catches); a `checkForJunos` (or a `junos` branch beside the `eos` one) per walk; `junos: {notes, packs, unavailable}` per flavor next to `eos`; `MplsDialects.labFor("junos")` renames the lab. Principle: **the lab is the truth**; Junos words name the knob that produces the lab's behaviour and say when it is not the Junos default. One model branch only where Junos cannot produce the lab's behaviour (LDP ordered control). IOS XR and EOS byte-identical (baselines).
- B (rejected): rewrite IOS XR text into Junos with a substitution table. Commands do not map one to one (`show mpls forwarding` is `mpls.0` or the forwarding table by context), and hidden routes, ordered control and `inet.3` cannot be phrased by replacement.
- C (rejected): separate Junos walk files per flavor. Four forks would drift from the IOS XR walks; the parity test would be the only glue.

## Validation

`node --test` green; `iosxr-baseline.json` and a new `eos-baseline.json` (written before any change) unchanged; Junos runs equal IOS XR step for step, outcome and packets (layer names aside) for every preset and an off-preset sweep (every endpoint pair × failure × option, >500 walks), except the LDP ordered-control walks named by one predicate; Junos goldens for the differences above; leak tests; contract test over every dialect × flavor; browser 1440/1024/390 (Juniper → MPLS ▾); JNCIE-SP review per flavor; then `junos-baseline.json` pins Junos.

## Left to the builder

Exact Junos output wording (≈ where quoted from memory); the LSP naming fallback when two tunnels share head and tail; `Bypass->` name format (the lab's links have no addresses); the SRGB default per release; the LDP-VPLS control-word default; whether a static Junos SR-TE LSP goes down when a non-first segment fails (if not, words or a guarded branch after the JNCIE review); the colored-route resolution configuration per release.

## Owner decisions (2026-12-01)

- Junos follows real behaviour: with the LDP gap the walk stops at PE1 (ordered control, no inet.3 route).
- Commands target MX on Junos 23.x.
- BGP-signalled VPLS / Kompella L2VPN: a later flavor, out of scope here.
