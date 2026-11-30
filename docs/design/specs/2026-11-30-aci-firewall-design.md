# ACI firewall: design

Status: revised after CCIE Security, CCIE Security/DC and builder reviews · 2026-11-30 · branch `aci-firewall`

## Intent and why

Most production ACI fabrics have a firewall in the path, and engineers struggle to see how a packet moves when one is there: which device is the gateway, how many times the packet crosses the fabric, which policy (ACI contract or firewall rule) decides, and what the headers look like on each leg. Packet Walk shows the two designs that dominate production (owner's call):

- **B1 – firewall as the gateway, "network-centric".** BDs are L2 only (unicast routing off); a firewall holds the gateway IP of each subnet. Traffic between subnets is bridged to the firewall, routed and checked there, and bridged back into the fabric.
- **C – perimeter firewall behind the L3Out.** The L3Out peer is a firewall; north-south traffic passes the ACI contract on the compute leaf and the firewall's rules, with interface PAT toward the internet.

Reach first (community teaching), later a team product (vExpertAI). Later projects: service graphs/PBR, VRF sandwich (B2), static NAT inbound, HA/clustering.

## Goals

- Traces for B1 and C on the ACI sample fabric, every step explained, with a verify command and a packet x-ray stack.
- Show the double policy: ACI contract (pcTag, stateless, on the leaf) vs firewall rule (IP/zone, stateful, on the firewall), and which one drops.
- Show B1's two fabric legs (the hairpin), each bridged in its own BD VNID.

## Non-goals

Service graphs/PBR, VRF sandwich, static/destination NAT, HA, IPS/app-ID/URL, firewall VPN, asymmetric routing failures, vendor CLI output, ARP to the firewall gateway (shown as not modelled, see below).

## Anti-goals

- Firewall behaviour a CCIE Security would call wrong: stateless replies, wrong rule order, private source addresses on the internet, inside/outside swapped.
- Reusing the routed-ACI model on bridged legs (router MACs, VRF VNID as data-plane VNID, BD gateway MAC).
- Technology vocabulary in the core.

## Approach (chosen)

Extend the ACI pack. Rejected: a separate firewall pack (duplicates the ACI model), a generic firewall in the core (technology knowledge in the core).

## Decided design

### Two firewalls (my call, from the ACI review: production separates them)

- **FW-Int** – internal segmentation firewall, gateway of the L2-only zones (B1). On `l102` port `Eth1/30` (trunk), one sub-interface per zone.
- **FW-Edge** – perimeter firewall (C). Its **inside** interface is the L3Out-WAN peer (on the L3Out's own leaf/port/VLAN: `l102 Eth1/48 VLAN 2048`, `198.19.255.2`); its **outside** interface faces the internet (never touches ACI, IP e.g. `203.0.113.2`, PAT address).

### Configuration (`tech/aci/config.js`, validated)

```js
vrfs: + {id:"zones", name:"Zones", vnid:2600020, pcTag:49154, enforced:false}       // network-centric: unenforced
bds:  + {id:"zone-a", name:"BD-Zone-A", vrf:"zones", vnid:1600301, unicastRouting:false,
         unknownUnicast:"flood", arpFlooding:true, gipo:"225.0.1.1"}                   // no gateway: the firewall has it
      + {id:"zone-b", … vnid:1600302, gipo:"225.0.1.2"}
epgs: + zone-a (bd zone-a), zone-b (bd zone-b)
endpoints: + hosts: zone-a host on l101, zone-b host on l101 (hairpin), zone-b host on l102 (firewall on the destination leaf)
firewalls:[
 {id:"fw-int", name:"FW-Int", mac:"0050.56aa.0001",          // physical-port MAC, shared by its sub-interfaces
  interfaces:[{id:"in-a", zone:"zone-a", leaf:"l102", port:"Eth1/30", vlan:301, epg:"zone-a", ip:"10.30.1.1/24"},
              {id:"in-b", zone:"zone-b", leaf:"l102", port:"Eth1/30", vlan:302, epg:"zone-b", ip:"10.30.2.1/24"}],
  rules:[{seq, name, from?, to?, src, dst, protocol:"TCP"|"UDP"|"ICMP"|"any", ports?, action:"permit"|"deny"}]},
 {id:"fw-edge", name:"FW-Edge", mac:"0050.56aa.0002",
  interfaces:[{id:"inside", zone:"inside", l3out:"wan", ip:"198.19.255.2/30"},
              {id:"outside", zone:"outside", ip:"203.0.113.2/29", pat:true}],
  rules:[…]}]
```

Validation: BD `unicastRouting:false` requires `arpFlooding:true` and allows no `gateway`; the subnet for L2-only BDs comes from the firewall interface (overlap and "endpoint IP inside subnet" use it); a gateway interface's `epg.bd === bd` and its leaf/port exist; an `l3out` interface's IP equals the L3Out `peer`; rule fields well formed; zone IDs unique per firewall.

### Firewall decision (pure, `firewallDecide(fw, inIf, outIf, flow)` in `tech/aci/model.js`)

Order (real firewalls): **session lookup → route lookup (egress interface/zone, or "no route") → rule match (first by seq; `from`/`to` default any) → implicit interzone deny → session created → ARP for the next hop → L2 rewrite**. Returns `{permits, rule, session, inIf, outIf, nat?, text}`.

- **Replies are explicit (my call, from both reviews):** a flow carries `reply:true` (presets set it; the custom-trace form gets a "Reply in an existing session" option). A reply is permitted by the session table only if the opposite flow would itself have been permitted (by the firewall rules **and** the ACI path); then the step says "session hit, rules not checked". Without such a session, a TCP reply (non-SYN) is dropped ("no session"), even if a rule would match. UDP: pseudo-session until idle timeout. ICMP echo-reply: stateful on most NGFWs, ASA only with `inspect icmp` (approx).
- **Deny** is a silent drop.
- **TTL:** text says the firewall is a routed hop; ASA/FTD do not decrement TTL by default, PAN/FortiGate do; the ACI legs are bridged and do not decrement either. TTL stays out of the x-ray (design rule).

### B1 trace (zone-a host → zone-b host, hairpin)

Leg 1 (BD zone-a): ingress (port/VLAN → EPG zone-a) → source-bd (**L2-only BD: off-subnet destination, so the host sent to its gateway's MAC = FW-Int's MAC; the leaf bridges, it does not route**) → lookup (MAC lookup in BD zone-a: FW MAC learned on l102 Eth1/30) → policy (VRF unenforced; text: "with enforcement on it would still pass: host and firewall share the EPG") → encap (iVXLAN, **BD VNID zone-a, sclass zone-a pcTag**) → transit → decap → **egress-lookup on the firewall leaf** (FW MAC local on Eth1/30) → **to-firewall** (sent out tagged VLAN 301).
Firewall: **firewall** step on the FW-Int node (session/route/rule; MAC rewrite src FW, dst host-B from the FW's ARP table; out on in-b VLAN 302).
Leg 2 (BD zone-b): re-entry ingress (port/VLAN 302 → EPG zone-b) → lookup (host-B MAC) → policy → encap (**BD VNID zone-b, sclass zone-b pcTag**) → transit-2 (its own spine hash; the model draws the first spine) → decap → egress-lookup → destination-epg → deliver.

- Same leaf as the firewall collapses the leg (no VXLAN); all on one leaf: no transit at all.
- First packet (`learned:false`): BD flood → GIPo (Replicate), policy at egress (existing flood path).
- Same subnet: bridged directly, never touches the firewall.
- Firewall drop: the trace ends at the firewall step.
- Same MAC in two BDs is legal (endpoints are keyed per BD); text explains why one BD for both zones would make it flap.

### C trace (perimeter firewall)

Outbound (routed BD host → internet): existing path (classify, contract on the compute leaf, fabric, border leaf route `0.0.0.0/0` → next hop 198.19.255.2, frame to **FW-Edge MAC**) → **firewall** (inside→outside, rules, session, **interface PAT**: src IP → 203.0.113.2, src port changes) → deliver to the internet. Inbound only from the Partner range (no NAT): partner → **firewall** (outside→inside, rules, session) → border leaf → classification (external EPG by longest prefix) → contract on the compute leaf → host. Presets include: contract drop before the firewall (outbound), firewall drop, and firewall permit then ACI contract drop (inbound). The reply trace makes the asymmetry explicit: ACI needs its return rule (stateless), the firewall uses its session.

### Unsupported (clear stop texts, my call)

- A flow between a zone (L2-only BD, VRF zones) and a routed BD or the outside (needs B2 / firewall routes) → `unsupported`: "Zones reach other networks only through the firewall's routes, which are not modelled (VRF sandwich)."
- ARP from a zone host to its gateway (the firewall) → stop text "ARP for the firewall gateway is flooded in the BD and answered by the firewall: not modelled yet." Never the ACI gateway-ARP path.

### Core change (my call, documented in `docs/TECH-PACK.md`)

A technology-neutral drop marker: `step.drop:true` on the step that drops. `scene.js` paints that step red (instead of keying only on the `policy` step) and `app.js` shows "Dropped on …" for it. Existing packs keep working: when no step has `drop`, the current `policy`/deny rule applies. Step IDs stay unique per run (`ingress-2`, `encap-2`, `transit-2`, `decap-2`, …); `transit` may be absent; a second spine crossing uses `transit-2` with `hop` geometry or its own spine reference (`run.spine2`) – the builder picks the smallest scene change that draws both legs.

### Nodes and scene

Firewalls are device nodes (`type:"Firewall"`, pipeline with their steps) placed in front of/next to their leaf; the internet stays an endpoint behind FW-Edge.

### Packet x-ray

- B1: arrival eth `host-A → FW-Int MAC` (config), dot1q = host's access VLAN; leg-1 iVXLAN VNID = zone-a BD VNID, sclass = zone-a pcTag; to-firewall adds VLAN 301; firewall: eth src FW MAC, dst host-B MAC (changed), VLAN 302; leg-2 iVXLAN VNID = zone-b BD VNID, sclass = zone-b pcTag; deliver with host-B's VLAN. No router MACs, no VRF VNID, no BD gateway MAC on these legs.
- C: frame to FW-Edge's MAC (config) instead of "router MAC"; firewall step shows the PAT rewrite (ip src, l4 ports changed).

### Use cases

- "Firewall as gateway (network-centric)": hairpin permit, firewall drop, same subnet (no firewall), reply in session, reply without session (dropped), firewall on the destination leaf.
- "Perimeter firewall": outbound with PAT, firewall drop, contract drop before the firewall, partner inbound, inbound permitted by the firewall then dropped by the contract.

### Verify commands (from the ACI review; firewall side vendor-neutral with per-vendor equivalents in `why`, `approx`)

- Leaf: `show endpoint mac 0050.56aa.0001`, `show system internal epm endpoint mac …`, `show vlan extended`, `show zoning-rule scope <vrfVNID>`.
- APIC: `moquery -c fvBD -f 'fv.BD.name=="BD-Zone-A"' | egrep 'unicastRoute|unkMacUcastAct|arpFlood'`, `moquery -c fvCEp -f 'fv.CEp.mac=="00:50:56:AA:00:01"'`.
- Border leaf (C): `show ip arp vrf <tenant>:<vrf> 198.19.255.2`, `show ip route vrf <tenant>:<vrf> 0.0.0.0/0`, `show bgp ipv4 unicast summary vrf <tenant>:<vrf>`.
- Firewall: ASA/FTD `packet-tracer input …`, `show conn`, `show access-list`; PAN `test security-policy-match …`, `show session all filter …`.

### Demo and docs

ACI demo grows as above; `sample-fabric.json`, README trace table, `trace.test.js`, ACI Model scope notes (physical domain/VLAN pool/static paths, HA virtual MAC, vendor differences) updated. Returning visitors with a saved custom config keep it (accepted; the default demo is not saved until a user applies a config). Cache bump.

## Constraints

Vanilla JS, no innerHTML, `node --test` green, contract test (incl. packets) for all presets, core neutral, 390 px.

## Validation

CCIE Security + CCIE Security/DC review of the implementation and a fresh code review before merge.

## Left to the builder

Exact step IDs within the rules above, firewall node placement, sample rule sets and IPs, verify wording.
