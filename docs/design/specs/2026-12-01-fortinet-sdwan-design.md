# Fortinet SD-WAN pack (design)

Owner-approved scope for `tech/fortisdwan/` (`?tech=fortisdwan`, vendor Fortinet, tab "SD-WAN").

## Model
- FortiGates are sites (spokes Branch-1, Branch-2; Hub-1 in the DC), laid out as leaves; transports (MPLS, Internet) as spines.
- Each site has SD-WAN zone `virtual-wan-link` with members `port1` (MPLS, cost 10) and `port2` (Internet, cost 1). Each member
  carries an IPsec overlay to the hub over its own transport (H1_MPLS, H1_INET); port2 also does direct Internet breakout.
- One performance SLA, `DC-SLA` (probe server, latency/jitter/loss thresholds), with each member's measured values in the config.
- SD-WAN rules (services) are checked in order on the spoke: destination (LAN IDs or prefixes), protocol, port. Strategies:
  manual, best quality (`priority`, lowest link-cost factor), lowest cost (`sla`: cheapest member that meets the SLA, then seq),
  maximize bandwidth (`load-balance`: every member in SLA). A member that is down is removed from the candidates; a rule with
  no member left is skipped. In `sla`/`load-balance` mode with members alive but none in SLA, FortiOS keeps the rule and uses
  the members in cost order (modelled, explained). No rule matches: the implicit rule, the routing table (ECMP over the
  overlays, source-ip-based; the twin shows the first member).
- Firewall policy after the egress decision (dstintf = the SD-WAN zone), first match, implicit deny; NAT on Internet breakout.
- ADVPN: branch to branch goes through the hub; `flow.shortcut` uses the shortcut tunnel straight to the other branch.

## Walk
`ingress → rule → member → policy → encap → transit → decap → deliver` (hub), `… policy → nat → transit → deliver` (breakout),
via hub: `… transit → hub → transit-2 (via) → decap → deliver`. Failures end in `stop`. Each step has a FortiOS 7.x command
(`diagnose sys sdwan service4`, `health-check status`, `member`, `get router info routing-table all`, `diagnose vpn tunnel list`,
`diagnose sys session list`, `diagnose debug flow`), illustrative ones marked ≈.

## X-ray
Original IP/L4; overlay: outer IP (member address → peer member address), ESP (encrypting). Breakout: source NAT to port2.

## Use cases
SD-WAN rules (VoIP best quality, CRM lowest cost, Office365 manual, implicit rule), Performance SLA (Internet out of SLA,
Internet down), ADVPN (via hub, shortcut). Goldens per preset, validation, the core contract.
