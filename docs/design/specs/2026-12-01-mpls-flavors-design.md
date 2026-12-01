# MPLS flavors: SR-TE + TI-LFA, RSVP-TE + FRR, L2VPN: design

Status: proposed · 2026-12-01 · branches `mpls-flavors` (core menu), `mpls-te`, `mpls-rsvp`, `mpls-l2vpn`

## Intent and why

Service-provider engineers struggle most with three things the MPLS tab does not show yet: why traffic leaves the IGP shortest path (traffic engineering), what happens to a packet in the first ~50 ms after a failure before the IGP converges (fast reroute), and how a customer's Ethernet frame crosses an MPLS core (L2VPN). Each is a label-stack story, which is what the packet x-ray shows best. The owner chose SR-TE + TI-LFA as the modern path (option A) and asked for RSVP-TE + FRR and L2VPN as well, all reachable from a menu on the MPLS tab.

## Goals

1. **Flavor menu (core, generic).** A pack may declare `flavors: [[id, label], …]` and `forFlavor(id)` (a variant: same `id`, `sample`, `validate`, storage; its own title, use cases and notes). The header tab of such a pack shows `▾` and opens a small menu of its flavors (button + popover; Escape and outside click close it; keyboard reachable). URL `?tech=mpls&flavor=te`; last flavor remembered per technology; phones list "MPLS · <flavor>" entries in the technology select. Switching flavor keeps the lab. MPLS flavors: **L3VPN + SR** (today, default), **SR-TE + TI-LFA**, **RSVP-TE + FRR**, **L2VPN**. The tab label becomes "MPLS".
2. **SR-TE + TI-LFA** (IOS XR):
   - SR policies `policies: [{id, name, headend, endpoint, color, segments: [nodeId | {adj: [a, b]}]}]`; automated steering: a VPN route whose site has `color` and whose next hop is the policy endpoint uses the policy (else the IGP path). Node SIDs = SRGB + index; adjacency SIDs dynamic and illustrative (≈).
   - TI-LFA: `flow.failLink: [a, b]` or a failed router (`unavailableSpine`), and `flow.converged` (false = repair phase, the default for these presets; true = after IGP convergence). The point of local repair (PLR) is the router just before the failure on the primary path; the repair list encodes the post-convergence path with the fewest segments that pre-failure FIBs forward correctly (node SID of the farthest such node, else an adjacency SID), pushed on top of the original stack.
   - Use cases: policy steering (color → segment list, stack shrinks hop by hop), link protection (the repair adds labels at the PLR), node protection, the same failure after convergence (no extra labels).
3. **RSVP-TE + FRR** (IOS XR):
   - `tunnels: [{id, name, headend, tail, path: [routerIds] | "dynamic", frr: "link" | "node" | "none"}]`; labels per hop come from RSVP Resv messages (illustrative, ≈), the tail asks for implicit-null; steering by autoroute announce; the VPN label sits under the tunnel label.
   - FRR facility backup: automatic bypass at each PLR (NHOP for link, NNHOP for node protection). In repair, the PLR swaps to the label the merge point expects (recorded in the RRO) and pushes the bypass label; after convergence the headend re-signals the LSP (make-before-break).
   - Use cases: explicit path, link protection, node protection, re-optimization after convergence; LDP/SR comparison in facts.
4. **L2VPN** (IOS XR, LDP-signalled):
   - VPWS `xconnects: [{id, name, a: {pe, interface, vlan?}, b: {…}, pwId, controlWord, mtu}]` and VPLS `bridgeDomains: [{id, name, pwId, acs: [{pe, interface, vlan?}]}]` with hosts carrying MACs.
   - The x-ray shows the customer's whole Ethernet frame under the control word, PW label and transport label; per-direction PW labels (≈).
   - Use cases: VPWS point-to-point, PW down on MTU mismatch, VPLS known MAC (one PW), unknown MAC flooded to every PE (copies shown), split horizon (never PW to PW).
5. **Scene (generic):** a link may be marked failed (`[a, b, {kind: "down"}]`), drawn as a broken red dashed line; repair and bypass legs coloured with `step.leg` / `run.legs` like the firewall legs.

## Non-goals

EVPN-VPWS and EVPN-MPLS, BGP-signalled VPLS / BGP-AD, H-VPLS, Flex-Algo, SRv6, PCE/PCEP, bandwidth admission and CSPF constraints (affinity, SRLG), microloop avoidance, LDP-over-RSVP, inter-AS, multicast.

## Anti-goals (what a CCIE SP would call wrong)

A TI-LFA repair computed on the post-failure FIB of other routers (it must use pre-failure forwarding); the headend repairing during FRR instead of the PLR; FRR bypass without swapping to the merge point's label; the RD/RT deciding anything in L2VPN; VPLS forwarding a frame from one PW to another; a control word present on one side only without saying the PW stays down; claiming SR-TE needs signalling hop by hop.

## Approach

- Chosen: one MPLS pack, one config; each flavor a separate model file (`tech/mpls/te.js`, `rsvp.js`, `l2vpn.js`) dispatched from `MplsLab.trace`, sharing SPF, label and x-ray helpers; `packs.js` tags each use case with its flavor; the core gets the generic flavor menu. Built in parallel (core menu first, then three builders, one per flavor), each reviewed by a CCIE SP before merge.
- Rejected: three new technology packs (three copies of the topology and lab, and a crowded header); one big `model.js` (three builders would collide).

## Validation

Goldens per preset and README tables per flavor; the existing L3VPN goldens unchanged; contract test on every flavor variant; x-ray stacks checked (label counts per hop); browser at 1440/1024/390 with the menu (keyboard, Escape, outside click, phone select); CCIE SP review per flavor; UI/UX review of the menu; owner's go before merge.

## Left to the builders

Exact sample additions (policies, tunnels, xconnects, bridge domains, extra hosts or links if a case needs them), step IDs beyond the existing ones (e.g. `steer`, `repair`, `bypass`, `pw-label`, `flood`), x-ray layer IDs, illustrative label values, IOS XR command per step.
