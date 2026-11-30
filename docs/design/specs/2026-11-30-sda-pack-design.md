# Cisco SD-Access pack: design

Status: approved by the owner (technology list; decision 4A: control plane collocated with the border) · 2026-11-30 · branch `sda-pack`

## Intent and why

Campus engineers struggle to see how SD-Access moves a packet: LISP resolution, the VXLAN-GPO header carrying the SGT, and group policy enforced at the egress edge. A new technology pack (`tech/sda/`, its own tab "Cisco SD-Access") walks one packet with a command and a packet x-ray at every step.

## Goals (v1)

Ingress classification (VN = VRF = LISP L3 instance-id, IP pool, SGT from ISE or static); anycast gateway; LISP map-cache hit, miss → Map-Request → proxy Map-Reply, negative Map-Reply → border (PETR); VXLAN-GPO encap (G=1, I=1, Group Policy ID = SGT, VNI = instance-id, UDP 4789) and IS-IS underlay; SGACL at the egress edge from the matrix; one border that is both internal and external (VRF-lite hand-off to a fusion device); VN isolation.

## Non-goals (v1)

SMR and host moves, L2 VNI (same-subnet bridging, ARP to the CP, L2 flooding), multicast, wireless, extended nodes, SD-Access/IP transit, fusion route leaking, pub/sub. A same-subnet flow across two edges returns `unsupported` with an explanation.

## Anti-goals (what a CCIE Enterprise would call wrong)

Policy at the ingress edge; a DGT in the header; wrong VXLAN bits; EVPN/BGP in the overlay; data packets through the CP; the destination edge answering the Map-Request; a negative Map-Reply meaning drop; OSPF underlay or non-Loopback0 RLOCs; HSRP instead of the anycast gateway; Catalyst Center or ISE forwarding packets; the SGT surviving a plain VRF-lite hand-off.

## Decided design

- **Control plane:** collocated with the border (Border/CP-1). `map-request` is a step on it (`hop:true`), `map-reply` back on the ingress edge (`hop:true`), in their own violet leg "LISP control · UDP 4342 · the first packet goes to the PETR or is dropped"; the data legs are cyan; the x-ray data stack is unchanged on those two steps (Map-Request/Reply fields in facts). ISE is a `type:"Controller"` node with `{kind:"control"}` links and no steps (like vSmart). Catalyst Center appears only in commands. Zero core changes.
- **Config:** `version:1, fabric:{name}, edges, intermediates, borders[{…,cp:true,handoff:{interface,vlans},internalPrefixes}], controlPlane, links, vns[{id,name,instanceId}], pools[{id,vn,prefix,gateway,gatewayMac,vlan,l2InstanceId}], groups[{id,name,sgt}], endpoints[{…,edge,port,pool,group,assignedBy}], sgacls[{id,name,aces}], matrix{defaultAction,cells[{src,dst,sgacl,final?}]}, fusion{id,name,routes[{vn,prefix}]}, ise{name}` with the planner's checks.
- **Demo:** Edge-1 (192.168.255.1), Edge-2 (.2), Border/CP-1 (.10), Int-1, Int-2; VNs Campus 4099, IoT 4100; pools Users 10.10.10.0/24 (VLAN 1021), Servers 10.10.20.0/24 (1022), Cams 10.30.0.0/24 (1031); SGTs Employees 17, Contractors 18, Servers 20, Cameras 30; endpoints Emp-1, Emp-2, Con-1 on Edge-1, Srv-1 (static), Cam-1 on Edge-2; SGACLs Allow_HTTPS, Deny_IP; matrix Employees→Servers Allow_HTTPS, Contractors→Servers Deny_IP, default permit; Fusion-1 routes Campus 0/0, IoT 198.51.100.0/24 only; internal prefix Campus 10.200.0.0/16; hand-off Gi1/0/48 VLAN 3001/3002.
- **Trace (pure):** resolve in the VN (endpoint /32 → edge RLOC; internal-border prefix → border; else negative reply, PETR = border); underlay = first up intermediate linked to both; a single `decide(cfg,srcSgt,dstSgt,flow)`; `flow.learned` default true, false inserts the LISP control leg (first-packet behaviour stated in facts and Model scope).
- **Steps:** known destination `ingress, lookup, encap, transit, decap, egress-lookup, policy (egress, badge), deliver`; miss inserts `map-request`@CP and `map-reply`@edge; outside: `… decap@border, border-route, deliver` (app = Fusion-1, a Router); VN isolation stop at `border-route`.
- **X-ray:** arrival eth (host → anycast gateway MAC), ip, l4 (no 802.1Q, no SGT in the frame); encap adds outer eth/ip (RLOC→RLOC)/udp (src approx, dst 4789)/`vxlan` "VXLAN-GPO" (flags G=1 I=1, Group Policy ID, VNI); transit reads outer dst; decap strips; border-route adds dot1q 3001.
- **Commands:** IOS XE 17.x as the planner listed (`show lisp instance-id … map-cache`, `show cts role-based permissions from … to …`, `show cts role-based sgt-map vrf …`, `show access-session …`, `show isis neighbors`, `show bgp vrf … `), ISE path for the matrix.
- **Use cases:** known destination (+ Int-1 down), first packet (map-cache miss), group-based policy (Emp→Srv 22 deny at Edge-2; Con→Srv 443 deny; Emp→Emp local), leaving the fabric (negative reply → fusion; internal prefix; IoT no route; border unavailable).

## Validation

`node --test` green (pack tests + core contract test), README section and golden table, browser 1366/1024/390 with 0 console errors, CCIE Enterprise (SD-Access) review before merge, tab header fits with five technologies.
