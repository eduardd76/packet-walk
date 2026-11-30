# ACI + F5 BIG-IP one-arm: design

Status: proposed · 2026-11-30 · branch `aci-f5`

## Intent and why

Most production ACI fabrics put a load balancer in the path of their applications, and the classic outage is asymmetric return: SNAT off, the server answers its ACI gateway instead of the load balancer, and the client resets a SYN-ACK it never expected. Packet Walk shows the F5 one-arm design on the service leaf (owner's calls: F5 on the service leaf, decision 3A: an internal client first) so engineers see the VIP, the translation, both ACI contracts and why SNAT matters.

## Goals

- An F5 BIG-IP (vendor dialect `tmsh`) attached one-arm to Leaf 103 (Eth1/31, VLAN 400) in EPG `LB-OneArm` of BD-LB (10.9.0.0/24, routed, VRF prod).
- Virtual servers: `vs-web` 10.9.0.100:443 with SNAT automap (self IP 10.9.0.5), `vs-web-nosnat` 10.9.0.100:8443 with SNAT off; pool `web-pool` = Web-02, Web-01 on 443, round robin, HTTPS monitor.
- Traces: client Reports-01 (Leaf 101) → VIP → member, its reply, member down, contract drop before the VIP, and the no-SNAT pair (forward delivered, reply bypasses the F5 and fails).
- Two ACI contracts, one per leg: `reports-vip` (Reports → LB, TCP 443 and 8443) and `lb-web` (LB → Web, TCP 443).
- Folded-in polish from the service-leaf review: the leaf's `role` shows as a tag ("service") and survives an APIC import; leaves off the path stop showing active-looking placeholder blocks; Leaf 103's blocks no longer overlap in the hairpin.

## Non-goals (v1)

Service graphs and PBR, two-arm, HA (floating self IPs, MAC masquerade, traffic groups), iRules and L7 (HTTP, SSL offload, persistence), ratio/least-connections, Auto Last Hop, ARP for the VIP, outside clients through FW-Edge (v2: firewall then F5 in one walk).

## Anti-goals (what an F5 or ACI expert would call wrong)

- The VIP as an ACI construct, or ACI load-balancing.
- No-SNAT shown as a forward failure (the forward works; the reply breaks), or the reply "dropped by the F5" (it never reaches it).
- Leaf 103 learning the client IP behind the F5 port ("Limit IP learning to subnet" is on by default).
- A Standard virtual shown as one end-to-end TCP connection without saying so: the twin shows the packet-level (FastL4-like) translation; notes say a Standard virtual is a full proxy with two connections.

## Approach

Extend the ACI pack like the firewall (rejected: a separate F5 pack that duplicates the ACI model; service graphs, which come later). Reuse the two-leg mechanics of `traceZones` (`step.leg`, `via` on `transit-2`, badges) in a new `traceVip`; a pure `adcDecide` holds the F5's choice.

## Decided design

- **Config (validated, all optional):**
  - `adcs:[{id:"f5",name:"BIG-IP-01",dialect:"tmsh",mac:"0094.a1f5.0001",leaf:"l103",port:"Eth1/31",vlan:400,epg:"lb",selfIp:"10.9.0.5/24",gateway:"10.9.0.1"}]` (≤4; EPG in a routed BD, self IP inside it).
  - `virtualServers:[{id,name,adc,vip,port,protocol,pool,snat:"automap"|"none"}]`, `pools:[{id,name,method:"round-robin",monitor,members:[{endpoint,port}]}]` (members are endpoints in the ADC's VRF).
  - VIP and self IP join the per-VRF address uniqueness check and must sit in BD-LB; attachment leaf/port/VLAN must not conflict.
  - Sample: BD `lb` "BD-LB" (VNID 1600150, gateway 10.9.0.1/24, GIPo 225.0.0.80), EPG `lb` "LB-OneArm" (pcTag 16392), contracts `reports-vip` and `lb-web`.
- **Flow:** destination `"vs:<id>"`; `memberDown:true` marks the member the rotation would pick as down (like `unavailableSpine`); the reply is `source:"vs:<id>"` with `reply:true`. Member choice: client source port mod pool size, skipping members down (the step says a real BIG-IP takes the next member).
- **`adcDecide(cfg,index,adc,vs,flow)`** → `{member, snat, reason:"pick"|"conn"|"down-skip"|"no-member", text}`.
- **Steps (VIP with SNAT, Reports-01 → VIP, member Web-02 on Leaf 102 = three leaves):** leg 1 `ingress, source-epg, source-bd, lookup` (VIP learned on Leaf 103), `policy` (reports-vip on Leaf 101), `encap, transit, decap, egress-lookup, to-adc`; `adc` on the F5 (badge "→ Web-02 · SNAT 10.9.0.5", tone rewrite); leg 2 `ingress-2` (EPG LB by port/VLAN), `lookup-2`, `policy-2` (lb-web on Leaf 103), `encap-2, transit-2, decap-2, egress-lookup-2, destination-epg, deliver`.
- **Reply:** leg 1 Web-02 → 10.9.0.5 (lb-web's return rule); `adc` is a connection hit that un-translates (badge "✓ conn · un-SNAT"); leg 2 to Reports-01 (reports-vip's return rule).
- **No SNAT:** forward delivered (fact: Limit IP learning to subnet); the reply is the ordinary routed trace Web-02 → Reports-01, one leg labelled "Reply · bypasses BIG-IP", denied at `policy` on Leaf 102 (no Web → Reports contract). With that contract added by a learner, it is delivered and then gets `client-reset` on the client with `drop:true`: "SYN-ACK from 198.51.100.11:443, not 10.9.0.100:8443 → RST" (outcome deny).
- **Member down:** badge "Web-02 down → Web-01", leg 2 back to Leaf 101; all down: `adc` with `drop:true`, badge "✕ no pool member".
- **Contract drop before the VIP:** Orders-01 → VIP, denied at `policy` on Leaf 102, no `adc` step.
- **X-ray:** arrival at the F5 eth (BD-LB gateway MAC → F5 MAC) + VLAN 400, IP 203.0.113.150 → 10.9.0.100; after `adc` source 10.9.0.5 (SNAT), destination 198.51.100.11 (DNAT), source port preserved (`approx`, BIG-IP default); leg 2 sclass 16392.
- **Verify (tmsh/ACI):** `tmsh show sys connection cs-client-addr … cs-server-addr …`, `tmsh list ltm virtual … pool source-address-translation`, `tmsh show ltm pool … members`, `tmsh list net self`; `show endpoint ip 10.9.0.100` on Leaf 103, `show zoning-rule scope <vrf> src-epg 16392 dst-epg <web>`, `moquery -c fvBD … | grep limitIpLearnToSubnets`.
- **Scene:** the F5 is `size:"slim"` beside Leaf 103 with its own accent (`accent:"steel"`, a cool blue-grey, generic); never in the same trace as a firewall in v1.
- **Use case** "Load balancers · F5 one-arm (SNAT)": `vip-snat`, `vip-reply`, `vip-member-down`, `vip-contract-drop`, `vip-nosnat`, `vip-nosnat-reply`; unavailable on configs without the virtual server.

## Validation

Tests first (config, `adcDecide`, goldens for every preset, README table); the whole-sample scan; browser at 1366/1024/390; reviews by an F5 specialist (source-port preserve, automap self-IP choice, reset behaviour) and a CCIE DC; owner's go before merge.

## Left to the builder

Exact rotation detail, step titles, x-ray layer IDs, the steel palette values.
