# Cisco SD-WAN technology pack (scope A): design

## Intent

Packet Walk exists because overlays break the mental model engineers built for a single switch: in ACI, VXLAN EVPN and SD-WAN the packet's real path is hidden behind encapsulation and a control plane. The third pack teaches Cisco Catalyst SD-WAN (formerly Viptela) the same way the ACI and EVPN packs do: one packet, step by step, on each WAN Edge, with the IOS XE SD-WAN command that proves each step on a real router.

Audience: network engineers learning or troubleshooting SD-WAN. Training tool, not an emulator.

## Goals (scope A)

- Site-to-site forwarding inside one service VPN: service-side ingress → centralized data policy → VPN lookup (OMP route → remote TLOCs) → tunnel choice + IPsec encap → transport → decap (label → VPN) → VPN lookup → deliver.
- Same-site traffic that never enters the overlay.
- VPN segmentation: no route between service VPNs.
- Centralized data policy (from-service direction): accept vs drop, matched by prefix/protocol/port.
- Transport behaviour: a transport down moves traffic to the other color; `restrict` color means tunnels form only to the same color, so an MPLS-only site cannot reach an Internet-only site.

## Non-goals (later)

- Application-Aware Routing / SLA classes (scope B, next).
- Control policy (hub-and-spoke, TLOC/route filtering), DIA/NAT, service chaining, localized policy/ACLs, multicast, TLOC extension, multi-region, IPv6, QoS.
- The Switches dialog for SD-WAN (v1 edits sites only in Edit configuration).
- Real ECMP hashing: when several tunnels qualify, the trace shows the first one in transport order and says real Edges load-share.

## Anti-goals

- vSmart must never appear on the data path. It is drawn dimmed, with dashed control links, and no step happens on it. OMP information appears as facts on Edge steps.
- No claim to model a live network or import running configs (positioning: teaching model, topology and addresses only).
- No changes to `core/app.js` that know about SD-WAN; anything new goes through existing `ui` hooks or a technology-neutral scene feature.

## Constraints

- Vanilla JS, classic `defer` scripts, globals, `module.exports` tail, dense style, no innerHTML (see docs/DEVELOPING.md).
- Must pass `core/contract.test.js` for every preset; golden traces in `tech/sdwan/trace.test.js`; `tech/sdwan/packs.test.js` checks every preset step has a `check` command.
- Bump `?v=N` in `index.html`.
- Commands: IOS XE SD-WAN (cEdge) syntax; mark `approx:true` where output wording varies by release.

## Approaches considered

1. **Reuse `PacketWalk.layout.fabric` with Edges as "leaves" and transports as "spines" (chosen).** Edges are open chassis in the front row, transports sit where spines sit, and the `transit` step crosses the chosen transport (`run.spine`). Zoom, focus buttons, the Unavailable picker and the contract tests work unchanged.
2. Custom map-style layout (sites around transport clouds): nicer for slides, but new scene code and visually inconsistent with the other packs.
3. Extending the EVPN pack: different config, model and command set; would bloat it.

## Design

### Config (`tech/sdwan/config.js`, `SdwanConfig = {demo, validate}`)

```js
{
  version:1, overlay:"ACME-WAN", orgName:"ACME",
  controllers:[{id:"vsmart1", name:"vSmart-1", systemIp:"1.1.1.3"}],
  edges:[      // WAN Edges (cEdge). siteId and systemIp are unique.
    {id:"dc1", name:"DC-Edge-1", siteId:100, systemIp:"1.1.100.1"},
    {id:"br1", name:"Branch-1",  siteId:201, systemIp:"1.1.201.1"},
    {id:"br2", name:"Branch-2",  siteId:202, systemIp:"1.1.202.1"},
    {id:"br3", name:"Branch-3",  siteId:203, systemIp:"1.1.203.1"}],
  transports:[ // display order only; tunnel preference comes from the TLOC preference attribute
    {id:"mpls", name:"MPLS", color:"mpls", restrict:true},
    {id:"inet", name:"Internet", color:"biz-internet", restrict:false}],
  tlocs:[      // one TLOC per edge per transport: (system IP, color, ipsec); ip = WAN interface (public) address
    // preference: the OMP TLOC preference (default 0; higher wins; equal = ECMP across those tunnels)
    {id:"dc1-mpls", edge:"dc1", transport:"mpls", ip:"172.16.100.1",   interface:"Gi0/0/0", preference:100},
    {id:"dc1-inet", edge:"dc1", transport:"inet", ip:"203.0.113.100",  interface:"Gi0/0/1", preference:0},
    {id:"br1-mpls", edge:"br1", transport:"mpls", ip:"172.16.201.1",   interface:"Gi0/0/0", preference:100},
    {id:"br1-inet", edge:"br1", transport:"inet", ip:"198.51.100.201", interface:"Gi0/0/1", preference:0},
    {id:"br2-mpls", edge:"br2", transport:"mpls", ip:"172.16.202.1",   interface:"Gi0/0/0", preference:100}, // Branch-2: MPLS only
    {id:"br3-inet", edge:"br3", transport:"inet", ip:"198.51.100.203", interface:"Gi0/0/1", preference:0}],  // Branch-3: Internet only
  vpns:[{id:"corp", name:"Corporate", vpn:10}, {id:"pos", name:"POS", vpn:20}],
  lans:[       // service-side subnets: advertised into OMP as routes in their VPN
    {id:"dc-corp", edge:"dc1", vpn:"corp", prefix:"10.100.10.0/24", interface:"Gi0/0/2"},
    {id:"dc-pos",  edge:"dc1", vpn:"pos",  prefix:"10.100.20.0/24", interface:"Gi0/0/3"},
    {id:"b1-corp", edge:"br1", vpn:"corp", prefix:"10.201.10.0/24", interface:"Gi0/0/2"},
    {id:"b1-pos",  edge:"br1", vpn:"pos",  prefix:"10.201.20.0/24", interface:"Gi0/0/3"},
    {id:"b2-corp", edge:"br2", vpn:"corp", prefix:"10.202.10.0/24", interface:"Gi0/0/2"},
    {id:"b3-corp", edge:"br3", vpn:"corp", prefix:"10.203.10.0/24", interface:"Gi0/0/2"}],
  endpoints:[  // hosts; ip must be inside their lan's prefix
    {id:"app1", name:"App-1",  lan:"dc-corp", ip:"10.100.10.10"},
    {id:"pay1", name:"Pay-1",  lan:"dc-pos",  ip:"10.100.20.10"},
    {id:"pc1",  name:"PC-1",   lan:"b1-corp", ip:"10.201.10.11"},
    {id:"pc2",  name:"PC-2",   lan:"b1-corp", ip:"10.201.10.12"},
    {id:"pos1", name:"POS-1",  lan:"b1-pos",  ip:"10.201.20.11"},
    {id:"pc3",  name:"PC-3",   lan:"b2-corp", ip:"10.202.10.11"},
    {id:"pc4",  name:"PC-4",   lan:"b3-corp", ip:"10.203.10.11"}],
  dataPolicy:{ // centralized data policy: apply-policy site-list <sites> data-policy <name> from-service, for the listed VPNs
    name:"DP-BRANCH", sites:["br1","br2","br3"], vpns:["corp"], defaultAction:"accept",
    // matches name lans (a data-prefix-list built from the lan's prefix), so mapped prefixes keep the preset meaning
    sequences:[{seq:10, name:"block-ssh-to-dc", match:{dstLan:"dc-corp", protocol:"TCP", dstPort:22}, action:"drop"}]}
}
```

Validation: counts (edges 1–24, transports 1–8, controllers 1–3, vpns 1–8, lans 1–64, endpoints 2–100), unique IDs/siteIds/systemIps/TLOC ids/VPN numbers (1–511, never 0 or 512), TLOC IPs unique and IPv4, at most one TLOC per (edge, transport), TLOC preference integer 0–4294967295 (default 0), every edge has ≥1 TLOC, lan prefixes valid and non-overlapping within a VPN (overlap across VPNs is allowed: that is the segmentation lesson), data-policy sites are edges and srcLan/dstLan are lans, endpoint IP inside its lan, data-policy VPNs exist, sequence fields valid (protocol TCP/UDP/ICMP/any, ports 1–65535, action accept/drop), `sample-fabric.json` not needed (EVPN has none; keep demo only in config.js). Error messages readable, as in EVPN.

### Trace (`tech/sdwan/model.js`, `SdwanLab.trace(cfg, index, flow)`)

Flow: `{source, destination, protocol, dstPort, srcPort?, unavailableSpine?}`; `unavailableSpine` names a transport (or an edge, which makes its hosts unreachable).

Decision order:
1. Route lookup by **destination IP in the source endpoint's VPN** (longest match over lans in that VPN, local and remote), as a router does. No match → `stop` at the ingress edge: "no route in VPN 20 for 10.100.10.10" (source VPN, destination IP), outcome `unreachable`. A match on a lan with a different host than the selected destination is fine: the packet goes where the route says (overlap lesson); the run's `app` node is the endpoint found at that IP in that lan, or the lan itself labelled "10.x.x.x (no host)" if none.
2. Same edge (route is a local lan) → ingress → lookup (connected route) → deliver; `local:true`; **no policy step** (the model applies centralized data policy only to traffic entering the overlay; scope note marks it as a simplification).
3. Data policy (`policy` step for traffic entering the overlay): applies when the ingress edge is in `dataPolicy.sites` and the source VPN is in `dataPolicy.vpns`; sequences in order, first match wins, else `defaultAction`. Not applied → step text "no centralized data policy applies here (site/VPN not in the apply-policy)", forwarded. Drop → outcome `deny`, run ends after `policy`. One function `decide(cfg, edge, vpn, src, dstIp, flow)` returns `{applies, permits, seq, text}`. Order: ingress → lookup → policy (policy needs the route to know the traffic enters the overlay; this is also how the drop counters read).
4. Tunnel choice: local TLOCs × remote TLOCs where both transports are up (not `unavailableSpine`) and colors are allowed: same color always; different colors only when neither color is `restrict`. Candidates = remote TLOCs with the highest OMP preference among those reachable; with several qualifying tunnels the Edge load-shares (ECMP) — the run draws the first (transport order) and the lookup/encap facts **always list every qualifying tunnel** with "ECMP: per-flow hash" when more than one. None → `stop` at lookup edge, `unreachable`, explaining which TLOCs exist and why no BFD session can form (restrict / transport down). With different colors the packet's transit is drawn through the local TLOC's transport (simplification noted in scope notes).
5. Steps: `ingress` (src edge) → `lookup` (OMP route, TLOC list with preference, chosen next hop) → `policy` → `encap` (IPsec ESP, outer src/dst = TLOC IPs, BFD session up, VPN label) → `transit` (run.spine = transport id) → `decap` (dst edge: SA decrypt, label → VPN) → `egress-lookup` (connected route on service interface) → `deliver`.

Facts per step include VPN, prefix, OMP route next hops (`system-ip, color, encap`), chosen TLOC pair, outer IPs, BFD state. Label: deterministic `1002 + vpn index` with a note that the edge allocates it (`approx`).

Run nodes: edges on the path as `pipeline:true` (standby labels `["Decap","VPN lookup","Deliver"]`), other edges compact via `layout.fabric(edgeIds, transportIds, focus)`, transports as devices (type `"Transport"`, label "MPLS · mpls"), controller node `vsmart1` (type `"Controller"`) placed above/behind the transports with links `[edgeId,"vsmart1",{kind:"control"}]` to each open edge, `web`/`app` hosts with `port` = "Gi0/0/2 · VPN 10". Data links = edge↔transport for each TLOC.

`checkFor(step, ctx)` (IOS XE SD-WAN), examples:
- ingress: `show sdwan running-config | section vrf definition 10` / `show ip interface brief` — interface in VRF 10.
- policy: `show sdwan policy from-vsmart` — the data-policy and its sequences; on drop add counters via `show sdwan policy data-policy-filter`.
- lookup: `show sdwan omp routes vpn 10 10.100.10.0/24` — C,I,R from each remote TLOC.
- encap: `show sdwan bfd sessions` — session to remote system IP, color pair, state up.
- transit: `show sdwan omp tlocs` / transport is outside SD-WAN: `show sdwan control connections` approx; prefer `show sdwan bfd sessions` on the source edge showing the color pair (approx).
- decap: `show sdwan ipsec inbound-connections`.
- egress-lookup: `show ip route vrf 10 <ip>` — connected via service interface.
- deliver: `show interface <if> | include output`.
- stop: segmentation → `show ip route vrf 10 <dst>`; no tunnel → `show sdwan bfd sessions` + `show sdwan omp tlocs`.

### Use cases (`tech/sdwan/packs.js`, via `Core.useCaseKit`)

1. **Site to site (one VPN)** — PC-1 → App-1 (TCP 443, delivered over MPLS because the DC's MPLS TLOC has preference 100); return App-1 → PC-1 (DC is not in the policy site-list); same site PC-1 → PC-2.
2. **VPN segmentation** — POS-1 (VPN 20) → App-1 (VPN 10): no route; POS-1 → Pay-1 delivered in VPN 20.
3. **Centralized data policy** — PC-1 → App-1 TCP 22 dropped by seq 10; TCP 443 accepted.
4. **Transports and color restrict** — PC-1 → App-1 with MPLS down → biz-internet; PC-4 (Internet-only) → App-1 over biz-internet; PC-3 (MPLS-only) → PC-4: unreachable (mpls is restrict, no common color).

Verify command templates per use case with `{edges.dc1.systemIp}`-style placeholders. Schema for the map-to-your-lab form: endpoints, lans, vpns, edges, tlocs? (tlocs have no id → give tlocs ids `dc1-mpls` etc. so applyValues works).

### UI hooks (`tech/sdwan/pack.js`)

`id:"sdwan"`, name "Cisco SD-WAN", title "Cisco SD-WAN Overlay", viewLabel "SD-WAN OVERLAY", tagline, summary (overlay · N sites, cards per VPN), focusTargets = edges, endpoints list "PC-1 · 10.201.10.11 (Branch-1, VPN 10)", failable `{label:"Unavailable transport or edge", choices: transports + edges}`, traffic default only (no ARP in v1), flowFacts (source/destination with VPN, protocol), choices, notes (Model scope, including simplifications: first-qualifying tunnel instead of ECMP, transit drawn on local color, no AAR/control policy/DIA, policy only from-service, label approximated, IOS XE syntax), links (Cisco SD-WAN design guide, OMP RFC-less note → Cisco docs). No `topology` hook.

### Core change (technology-neutral)

`core/scene.js`: a link `[a, b, {kind:"control"}]` is drawn as a thin dashed, dim line and never highlighted by the packet; `docs/TECH-PACK.md` documents it. Node types `Transport` and `Controller` render with the existing device box (optionally a distinct palette for `Controller`: dim). Contract test already allows any node type.

### Wiring

`index.html`: four script tags (`config, model, packs, pack`; no topology.js), bump `?v=`. README: add SD-WAN to the pack list and a short "Try a few traces" table matching the golden tests. docs/DEVELOPING.md: one paragraph for the SD-WAN pack.

## Calls made after the builder review (author's, not discussed with the user)

- Data policy has a `sites` list (apply-policy site-list) and applies only to traffic entering the overlay; same-edge traffic shows no policy step (scope note: simplification).
- Sequence matches name lans (`srcLan`/`dstLan`) instead of literal prefixes, so mapped labs keep preset meaning.
- Route lookup is by destination IP in the source VPN (overlap across VPNs allowed).
- Tunnel preference = OMP TLOC `preference` (sample: MPLS 100, Internet 0); equal preference = ECMP, and facts always list every qualifying tunnel.

## Left to the builder

Exact prose of step details and notes, palette for Controller/Transport, layout offset for the controller node, exact verify command wording (keep IOS XE SD-WAN, mark approx where unsure), test structure mirroring `tech/evpn/trace.test.js`.
