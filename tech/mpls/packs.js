"use strict";
// MPLS L3VPN + SR use cases: presets, verify commands (IOS XR), and the mapping-form schema.
// Generic helpers (find, label, applyValues, resolve) come from the core use-case kit.
const MplsPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");

  const schema = {
    hosts:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"}],
    sites:[{key:"prefix",label:"Site prefix (from the CE)",type:"text"},{key:"interface",label:"PE interface",type:"text"}],
    vrfs:[{key:"rd",label:"Route distinguisher",type:"text"},{key:"import",label:"Import route targets",type:"list"},{key:"export",label:"Export route targets",type:"list"}],
    routers:[{key:"name",label:"Name",type:"text"},{key:"loopback",label:"Loopback (/32)",type:"text"},{key:"sidIndex",label:"Prefix-SID index",type:"int",optional:true}]
  };
  const typeLabels = {hosts:"Host",sites:"Site",vrfs:"VRF",routers:"Router"};
  const a1a2={source:"ha1",destination:"ha2"};

  const packs = [
    {id:"l3vpn",group:"L3VPN forwarding",title:"L3VPN over SR-MPLS",
      summary:"A1 at PE1 talks to A2 at PE2 in VRF CUST-A. PE1 finds a VPNv4 route whose next hop is PE2's loopback, pushes two labels (the SR transport label and the VPN label), the P routers swap the top label, P2 pops it (PHP) and PE2 reads the VPN label.",
      presets:[
        {id:"a1-a2",label:"A1 → A2",flow:a1a2},
        {id:"reply",label:"Reply A2 → A1",flow:{source:"ha2",destination:"ha1",dstPort:51000,srcPort:443}}],
      verify:["show bgp vpnv4 unicast vrf {vrfs.a-pe1.name} {sites.a2.prefix}  ({routers.pe1.name}: Source RD {vrfs.a-pe2.rd}, next hop {routers.pe2.loopback}, Received Label = the VPN label)",
        "show cef vrf {vrfs.a-pe1.name} {hosts.ha2.ip}  ({routers.pe1.name}: labels imposed: the SR label of {routers.pe2.loopback}, then the VPN label)",
        "show mpls forwarding prefix {routers.pe2.loopback}/32  ({routers.p1.name}: the same SR label in and out; on {routers.p2.name}: Outgoing Label Pop)",
        "show isis segment-routing label table  (any router: SRGB base + prefix-SID index {routers.pe2.sidIndex} for {routers.pe2.loopback}/32)",
        "show mpls forwarding labels  ({routers.pe2.name}: the VPN label points at {sites.a2.prefix}[V] on {sites.a2.interface})"]},
    {id:"ldp",group:"Transport",title:"The same over LDP",
      summary:"The same VPN, with LDP as the transport. Every router binds its own local label to PE2's loopback, so the transport label changes at every hop, unlike SR. LDP also needs every router on the path: P3 runs none, so P2 has no label toward it and the LSP to PE3 breaks there (a classic mid-path black hole).",
      presets:[
        {id:"ldp",label:"A1 → A2 over LDP",flow:{...a1a2,ldp:true}},
        {id:"ldp-broken",label:"A1 → A3 (P3 has no LDP)",flow:{source:"ha1",destination:"ha3",ldp:true}}],
      verify:["show mpls ldp bindings {routers.pe2.loopback}/32  ({routers.pe1.name}: one local binding, and a remote binding per neighbour; each router's values differ)",
        "show mpls forwarding prefix {routers.pe2.loopback}/32  ({routers.p1.name}: Local Label ≠ Outgoing Label)",
        "show mpls ldp neighbor  ({routers.p2.name}: no session with {routers.p3.name})",
        "show mpls forwarding prefix {routers.pe3.loopback}/32  ({routers.p2.name}: Outgoing Label Unlabelled)"]},
    {id:"explicit-null",group:"Transport",title:"PHP or explicit-null",
      summary:"By default the egress PE advertises implicit-null, so the penultimate P pops the transport label (PHP) and the VPN label arrives alone. With explicit-null the penultimate P swaps to label 0 instead, and the egress PE still sees the transport label's TC bits.",
      presets:[
        {id:"php",label:"A1 → A2, PHP (default)",flow:a1a2},
        {id:"exp-null",label:"A1 → A2, explicit-null",flow:{...a1a2,explicitNull:true}}],
      verify:["show mpls forwarding prefix {routers.pe2.loopback}/32  ({routers.p2.name}: Outgoing Label Pop by default, Exp-Null-v4 with explicit-null)",
        "show running-config router isis  ({routers.pe2.name}: prefix-sid index {routers.pe2.sidIndex} explicit-null under interface Loopback0)",
        "show isis database verbose {routers.pe2.name}  (the Prefix-SID sub-TLV of {routers.pe2.loopback}/32 with the E flag set)"]},
    {id:"rd",group:"Control plane",title:"Overlapping prefixes and the RD",
      summary:"CUST-B uses the same prefixes and host addresses as CUST-A. Different RDs keep the two VPNv4 routes apart; the route targets decide which VRF imports which. CUST-B uses per-VRF labels, so PE2 does an IP lookup. A1 has no route to C2: another VRF is another table.",
      presets:[
        {id:"b1-b2",label:"B1 → B2 (same IPs as CUST-A)",flow:{source:"hb1",destination:"hb2"}},
        {id:"a1-c2",label:"A1 → C2 (another VRF)",flow:{source:"ha1",destination:"hc2"}}],
      verify:["show bgp vpnv4 unicast  ({routers.pe1.name}: {sites.b2.prefix} twice, under RD {vrfs.a-pe2.rd} and RD {vrfs.b-pe2.rd})",
        "show mpls forwarding labels  ({routers.pe2.name}: {vrfs.b-pe2.name}: Per-VRF Aggr[V], Outgoing Label Aggregate)",
        "show route vrf {vrfs.a-pe1.name} {hosts.hc2.ip}  ({routers.pe1.name}: % Network not in table)"]},
    {id:"rt",group:"Control plane",title:"Route-target mismatch",
      summary:"CUST-C on PE1 imports 65000:30 but PE2 exports 65000:300: a typo. PE1 never installs C2's route, so C1 → C2 dies at the VRF lookup, while C2 → C1 works because PE2's import is right. Import is decided by route targets alone.",
      presets:[
        {id:"typo",label:"C1 → C2 (RT typo)",flow:{source:"hc1",destination:"hc2"}},
        {id:"other-way",label:"C2 → C1 works",flow:{source:"hc2",destination:"hc1"}}],
      verify:["show running-config vrf {vrfs.c-pe1.name}  ({routers.pe1.name}: the import route-target does not match what {routers.pe2.name} exports)",
        "show bgp vpnv4 unicast rd {vrfs.c-pe2.rd} {sites.c2.prefix} detail  ({routers.pe2.name}: Extended community RT: the export route target)",
        "show bgp vpnv4 unicast rd {vrfs.c-pe2.rd} {sites.c2.prefix}  ({routers.pe1.name}: not found: the update is dropped unless retain route-target all is set)",
        "show route vrf {vrfs.c-pe2.name} {hosts.hc1.ip}  ({routers.pe2.name}: via {routers.pe1.loopback}: the other direction is fine)"]},
    {id:"no-sid",group:"Transport",title:"No label to the next hop",
      summary:"PE3 has no prefix-SID on its loopback. PE1 has a VPN route to A3 with next hop 10.0.0.5, but no SR label to reach it, so there is no LSP: the twin drops the packet at PE1. A VPN route alone is not enough; the next hop needs a labelled path.",
      presets:[{id:"a1-a3",label:"A1 → A3 (no prefix-SID)",flow:{source:"ha1",destination:"ha3"}}],
      verify:["show isis segment-routing label table  ({routers.pe1.name}: no entry for {routers.pe3.loopback}/32)",
        "show isis database verbose {routers.pe3.name}  (no Prefix-SID sub-TLV for {routers.pe3.loopback}/32)",
        "show cef vrf {vrfs.a-pe1.name} {hosts.ha3.ip}  ({routers.pe1.name}: no transport label in labels imposed)"]},
    {id:"reroute",group:"Failure",title:"P1 down: IGP reroute",
      summary:"P1 fails. IS-IS recomputes the path to PE2's loopback over the PE1–P2 link; the SR label stays the same because it is global, and P2 is now the penultimate hop. With PE2 itself down, its VPN routes become unusable: the next hop leaves the IGP.",
      presets:[
        {id:"p1-down",label:"A1 → A2, P1 down",flow:{...a1a2,unavailableSpine:"p1"}},
        {id:"pe2-down",label:"A1 → A2, PE2 down",flow:{...a1a2,unavailableSpine:"pe2"}}],
      verify:["show isis route {routers.pe2.loopback}/32  ({routers.pe1.name}: via {routers.p2.name} once {routers.p1.name} is down)",
        "show mpls forwarding prefix {routers.pe2.loopback}/32  ({routers.pe1.name}: the same SR label, now toward {routers.p2.name})",
        "show bgp vpnv4 unicast vrf {vrfs.a-pe1.name} {sites.a2.prefix}  ({routers.pe1.name}: with {routers.pe2.name} down the path is inaccessible or withdrawn)"]},
  ];

  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  // The flow a preset runs. There is no policy in this pack, so ports are fixed.
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",ldp:false,explicitNull:false,...preset.flow});
  const available=(preset,cfg)=>preset.flow.source!==preset.flow.destination&&
    Boolean(find(cfg,"hosts",preset.flow.source))&&Boolean(find(cfg,"hosts",preset.flow.destination))&&
    (preset.flow.unavailableSpine===undefined||cfg.routers.some(({id})=>id===preset.flow.unavailableSpine));
  // The config a use case needs: its hosts → their sites → VRFs, plus every router.
  function entitiesFor(pack,cfg) {
    const ids={hosts:new Set(),sites:new Set(),vrfs:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const host=find(cfg,"hosts",id), site=host&&find(cfg,"sites",host.site);
        if (host) ids.hosts.add(host.id);
        if (site) { ids.sites.add(site.id); ids.vrfs.add(site.vrf); }
      }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),...cfg.routers.map(({id})=>({type:"routers",id}))];
  }

  // Arista EOS: the same use cases and presets, with EOS verify commands (and titles or labels where IOS XR words were).
  const eos={
    l3vpn:{verify:["show bgp vpn-ipv4 {sites.a2.prefix} detail  ({routers.pe1.name}: route distinguisher {vrfs.a-pe2.rd}, next hop {routers.pe2.loopback}, the remote label = the VPN label)",
      "show ip route vrf {vrfs.a-pe1.name} {hosts.ha2.ip}  ({routers.pe1.name}: B I via {routers.pe2.loopback}: the SR label of {routers.pe2.loopback}, then the VPN label)",
      "show mpls lfib route  ({routers.p1.name}: the same SR label in and out; on {routers.p2.name}: pop)",
      "show isis segment-routing prefix-segments  (any router: index {routers.pe2.sidIndex} for {routers.pe2.loopback}/32; the label is the SRGB base + the index)",
      "show mpls lfib route  ({routers.pe2.name}: the VPN label points at {sites.a2.prefix} in {vrfs.a-pe2.name}, out of {sites.a2.interface})"]},
    ldp:{verify:["show mpls ldp bindings {routers.pe2.loopback}/32  ({routers.pe1.name}: one local binding, and a remote binding per neighbour; each router's values differ)",
      "show mpls lfib route  ({routers.p1.name}: the LDP entry for {routers.pe2.loopback}/32: in label ≠ out label)",
      "show mpls ldp neighbor  ({routers.p2.name}: no session with {routers.p3.name})",
      "show mpls ldp bindings {routers.pe3.loopback}/32  ({routers.p2.name}: no remote binding from {routers.p3.name}, so no outgoing label)"]},
    "explicit-null":{verify:["show mpls lfib route  ({routers.p2.name}: pop for {routers.pe2.loopback}/32 by default, a swap to explicit-null (0) with explicit-null)",
      "show running-config interfaces Loopback0  ({routers.pe2.name}: node-segment ipv4 index {routers.pe2.sidIndex}, with explicit-null where the release supports it ≈)",
      "show isis database detail {routers.pe2.name}  (the prefix-SID of {routers.pe2.loopback}/32 with the E flag set)"]},
    rd:{verify:["show bgp vpn-ipv4  ({routers.pe1.name}: {sites.b2.prefix} twice, under RD {vrfs.a-pe2.rd} and RD {vrfs.b-pe2.rd})",
      "show mpls lfib route  ({routers.pe2.name}: one VPN label for VRF {vrfs.b-pe2.name}: pop, then an IP lookup)",
      "show ip route vrf {vrfs.a-pe1.name} {hosts.hc2.ip}  ({routers.pe1.name}: no route)"]},
    rt:{verify:["show running-config section router bgp  ({routers.pe1.name}: under vrf {vrfs.c-pe1.name} the route-target import vpn-ipv4 does not match what {routers.pe2.name} exports)",
      "show bgp vpn-ipv4 {sites.c2.prefix} detail  ({routers.pe2.name}: Extended Community: Route-Target-AS: the export route target)",
      "show bgp vpn-ipv4 {sites.c2.prefix} detail  ({routers.pe1.name}: not imported into {vrfs.c-pe1.name})",
      "show ip route vrf {vrfs.c-pe2.name} {hosts.hc1.ip}  ({routers.pe2.name}: B I via {routers.pe1.loopback}: the other direction is fine)"]},
    "no-sid":{verify:["show isis segment-routing prefix-segments  ({routers.pe1.name}: no entry for {routers.pe3.loopback}/32)",
      "show isis database detail {routers.pe3.name}  (no prefix-SID for {routers.pe3.loopback}/32)",
      "show isis segment-routing tunnel  ({routers.pe1.name}: no tunnel to {routers.pe3.loopback}/32)"]},
    reroute:{verify:["show ip route {routers.pe2.loopback}/32  ({routers.pe1.name}: I L2 via {routers.p2.name} once {routers.p1.name} is down)",
      "show isis segment-routing tunnel  ({routers.pe1.name}: the same SR label to {routers.pe2.loopback}/32, now via {routers.p2.name})",
      "show bgp vpn-ipv4 {sites.a2.prefix} detail  ({routers.pe1.name}: with {routers.pe2.name} down the path is withdrawn, or its next hop unresolved)"]},
  };

  // Juniper Junos (MX, Junos 23.x): the same use cases and presets, with Junos verify commands.
  const junos={
    l3vpn:{summary:"A1 at PE1 talks to A2 at PE2 in routing instance CUST-A. PE1 holds a VPN route (bgp.l3vpn.0) whose protocol next hop is PE2's lo0.0 and resolves it in inet.3, pushes two labels (the SR transport label and the VPN label), the P routers swap the top label, P2 pops it (PHP) and PE2 reads the VPN label.",
      verify:["show route table bgp.l3vpn.0 {vrfs.a-pe2.rd}:{sites.a2.prefix} detail  ({routers.pe1.name}: Protocol next hop {routers.pe2.loopback}, VPN Label = the VPN label, Communities: the target)",
        "show route table {vrfs.a-pe1.name}.inet.0 {hosts.ha2.ip} detail  ({routers.pe1.name}: the active BGP route, its protocol next hop {routers.pe2.loopback} resolved in inet.3)",
        "show route table inet.3 {routers.pe2.loopback}/32  ({routers.pe1.name}: L-ISIS/14, Push the SR label: SRGB start-label + index {routers.pe2.sidIndex})",
        "show route forwarding-table vpn {vrfs.a-pe1.name} destination {hosts.ha2.ip} extensive  ({routers.pe1.name}: Push the VPN label, Push the SR label (top))",
        "show route table mpls.0  ({routers.p1.name}: the same SR label in and out, Swap; on {routers.p2.name}: Pop, and the same for its (S=0) twin)",
        "show route table mpls.0  ({routers.pe2.name}: the VPN label: Pop, to the CE on {sites.a2.interface})"]},
    ldp:{summary:"The same VPN, with LDP as the transport. Every router binds its own label to PE2's lo0.0, so the transport label changes at every hop, unlike SR. LDP also needs every router on the path: P3 runs none, and with ordered control (how Junos LDP works) no router upstream of it ever gets a label for PE3's lo0.0. PE1 has no LDP route to PE3 in inet.3, the VPN route is hidden, and PE1 drops the packet itself.",
      verify:["show ldp database session {routers.p1.loopback}  ({routers.pe1.name}: the input label for {routers.pe2.loopback}/32 is the one {routers.p1.name} advertised; the output labels are {routers.pe1.name}'s own)",
        "show route table inet.3 {routers.pe2.loopback}/32  ({routers.pe1.name}: LDP/9, preferred over L-ISIS/14 by default ≈)",
        "show route table mpls.0  ({routers.p1.name}: the LDP label in ≠ the label out)",
        "show ldp neighbor  ({routers.p2.name}: no session with {routers.p3.name})",
        "show route table inet.3 {routers.pe3.loopback}/32  ({routers.pe1.name}: no LDP route: ordered control, no binding ever reached it)"]},
    "explicit-null":{verify:["show route table mpls.0  ({routers.p2.name}: Pop for the SR label of {routers.pe2.loopback} by default, Swap 0 with explicit-null)",
      "show configuration protocols isis source-packet-routing  ({routers.pe2.name}: explicit-null, node-segment ipv4-index {routers.pe2.sidIndex})",
      "show isis database {routers.pe2.name}.00-00 extensive  (the prefix-SID of {routers.pe2.loopback}/32 with the E flag set ≈)"]},
    rd:{summary:"CUST-B uses the same prefixes and host addresses as CUST-A. Different route distinguishers keep the two VPN routes apart in bgp.l3vpn.0; the route targets decide which routing instance imports which. CUST-B uses vrf-table-label (one label per VRF), so PE2 does an IP lookup. A1 has no route to C2: another routing instance is another table.",
      verify:["show route table bgp.l3vpn.0  ({routers.pe1.name}: {sites.b2.prefix} twice, as {vrfs.a-pe2.rd}:{sites.b2.prefix} and {vrfs.b-pe2.rd}:{sites.b2.prefix})",
        "show route table mpls.0  ({routers.pe2.name}: the label of {vrfs.b-pe2.name} points at an lsi interface (vrf-table-label): pop, then an IP lookup)",
        "show route table {vrfs.a-pe1.name}.inet.0 {hosts.hc2.ip}  ({routers.pe1.name}: nothing listed)"]},
    rt:{summary:"CUST-C on PE1 imports target:65000:30 but PE2 exports target:65000:300: a typo. No vrf-import on PE1 accepts the route, so PE1 does not even keep it, and C1 → C2 dies at the routing-instance lookup, while C2 → C1 works because PE2's import is right. Import is decided by route targets alone.",
      verify:["show configuration routing-instances {vrfs.c-pe1.name}  ({routers.pe1.name}: the vrf-target does not match what {routers.pe2.name} exports)",
        "show route table bgp.l3vpn.0 {vrfs.c-pe2.rd}:{sites.c2.prefix} detail  ({routers.pe2.name}: Communities: the export target)",
        "show route receive-protocol bgp {routers.pe2.loopback} table bgp.l3vpn.0  ({routers.pe1.name}: {sites.c2.prefix} is missing: no vrf-import accepts it; with keep all it would be kept, still not imported)",
        "show route table {vrfs.c-pe2.name}.inet.0 {hosts.hc1.ip}  ({routers.pe2.name}: via {routers.pe1.loopback}: the other direction is fine)"]},
    "no-sid":{summary:"PE3 has no prefix-SID on its lo0.0. PE1 receives the VPN route to A3 with protocol next hop 10.0.0.5, but BGP resolves it in inet.3 only and there is no SR route there: the route is hidden (Unusable next hop), never active in CUST-A.inet.0, and PE1 drops the packet. A VPN route alone is not enough; the next hop needs an LSP.",
      verify:["show route table inet.3 {routers.pe3.loopback}/32  ({routers.pe1.name}: no route: {routers.pe3.name} advertises no prefix-SID)",
        "show isis database {routers.pe3.name}.00-00 extensive  (no prefix-SID for {routers.pe3.loopback}/32)",
        "show route table bgp.l3vpn.0 {vrfs.a-pe3.rd}:{sites.a3.prefix} hidden extensive  ({routers.pe1.name}: Next hop type: Unusable)"]},
    reroute:{summary:"P1 fails. IS-IS recomputes the path to PE2's lo0.0 over the PE1–P2 link; the SR label stays the same because it is global, and P2 is now the penultimate hop. With PE2 itself down, its VPN routes are hidden (the protocol next hop no longer resolves in inet.3) and then withdrawn.",
      verify:["show isis route {routers.pe2.loopback}/32  ({routers.pe1.name}: via {routers.p2.name} once {routers.p1.name} is down)",
        "show route table inet.3 {routers.pe2.loopback}/32  ({routers.pe1.name}: the same SR label, now to {routers.p2.name})",
        "show route table bgp.l3vpn.0 {vrfs.a-pe2.rd}:{sites.a2.prefix} hidden extensive  ({routers.pe1.name}: with {routers.pe2.name} down: Next hop type: Unusable, then withdrawn)"]},
  };

  // Nokia SR OS (7750 SR, MD-CLI, SR OS 24.x): the same use cases and presets, with SR OS show commands.
  const sros={
    l3vpn:{summary:"A1 at PE1 talks to A2 at PE2 in VPRN CUST-A (service 100). PE1 holds a VPN-IPv4 route whose next hop is PE2's system address and resolves it in the tunnel table (auto-bind-tunnel over SR-ISIS, never the route table), pushes two labels (the SR transport label and the VPN label), the P routers swap the top label, P2 pops it (PHP) and PE2 reads the VPN label.",
      verify:["show service id {vrfs.a-pe1.service} base  ({routers.pe1.name}: VPRN {vrfs.a-pe1.name}, interface to-ce-{sites.a1.id} on sap {sites.a1.interface}, Up)",
        "show router bgp routes vpn-ipv4 {sites.a2.prefix} hunt  ({routers.pe1.name}: RD {vrfs.a-pe2.rd}, next hop {routers.pe2.loopback}, the VPN label, the target community)",
        "show router {vrfs.a-pe1.service} route-table {sites.a2.prefix} extensive  ({routers.pe1.name}: BGP VPN, next hop {routers.pe2.loopback} (tunneled:SR-ISIS))",
        "show router tunnel-table {routers.pe2.loopback}/32  ({routers.pe1.name}: owner isis (0), Pref 11, the SR label: SRGB start + index {routers.pe2.sidIndex})",
        "show router isis prefix-sids  ({routers.p1.name}: index {routers.pe2.sidIndex} for {routers.pe2.loopback}/32, the same label in and out; {routers.p2.name} pops it)",
        "show router bgp routes vpn-ipv4 {sites.a2.prefix} hunt  ({routers.pe2.name}: advertised with the VPN label; the lab's per-prefix label is label-mode next-hop)"]},
    ldp:{summary:"The same VPN, with LDP as the transport. Every router binds its own label to PE2's system address, so the transport label changes at every hop, unlike SR. LDP also needs every router on the path: P3 runs none, and with ordered control (how SR OS LDP works) no router upstream of it ever gets a label for PE3's system address. PE1 has no LDP tunnel to PE3 in the tunnel table, the VPN-IPv4 route stays unresolved, and PE1 drops the packet itself.",
      verify:["show router ldp bindings active prefixes prefix {routers.pe2.loopback}/32  ({routers.pe1.name}: the egress label is the one {routers.p1.name} advertised; each router's values differ)",
        "show router tunnel-table {routers.pe2.loopback}/32  ({routers.pe1.name}: owner ldp, Pref 9 ≈, preferred over SR-ISIS (11) unless tunnel-table-pref is lowered)",
        "show router ldp bindings active prefixes prefix {routers.pe2.loopback}/32  ({routers.p1.name}: ingress label ≠ egress label)",
        "show router ldp session  ({routers.p2.name}: no session with {routers.p3.name})",
        "show router tunnel-table {routers.pe3.loopback}/32  ({routers.pe1.name}: no LDP tunnel: ordered control, no binding ever reached it)"]},
    "explicit-null":{summary:"With PHP the penultimate P pops the transport label and the VPN label arrives alone (SR-ISIS node SIDs request PHP by default ≈; for LDP and RSVP it is implicit-null-label, believed disabled by default ≈). With the lab's explicit-null the penultimate P swaps to label 0 instead, and the egress PE still sees the transport label's TC bits; SR OS's own non-PHP form keeps a real label to the egress ≈.",
      verify:["show router isis prefix-sids  ({routers.p2.name}: the node SID of {routers.pe2.loopback}/32; pop by default, a swap to 0 with explicit-null)",
        "show router isis database {routers.pe2.name}.00-00 detail  (the prefix-SID of {routers.pe2.loopback}/32 and its flags ≈)",
        "show router ldp bindings active prefixes prefix {routers.pe2.loopback}/32  ({routers.p2.name}: with LDP, implicit null from {routers.pe2.name} only with implicit-null-label enabled ≈)"]},
    rd:{summary:"CUST-B uses the same prefixes and host addresses as CUST-A. Different route distinguishers keep the two VPN-IPv4 routes apart; the targets decide which VPRN imports which. CUST-B uses label-mode vrf (one label per VPRN, the SR OS default), so PE2 does an IP lookup. A1 has no route to C2: another VPRN is another table.",
      verify:["show router bgp routes vpn-ipv4 {sites.b2.prefix}  ({routers.pe1.name}: {sites.b2.prefix} twice, under RD {vrfs.a-pe2.rd} and RD {vrfs.b-pe2.rd})",
        "show router bgp routes vpn-ipv4 {sites.b2.prefix} hunt  ({routers.pe2.name}: VPRN {vrfs.b-pe2.name} advertises one label for the whole VPRN: label-mode vrf)",
        "show router {vrfs.a-pe1.service} route-table {hosts.hc2.ip}  ({routers.pe1.name}: no entry)"]},
    rt:{summary:"CUST-C on PE1 imports target:65000:30 but PE2 exports target:65000:300: a typo. No VPRN on PE1 accepts the route (vrf-target or vrf-import), so PE1 does not even keep it, and C1 → C2 dies at the VPRN lookup, while C2 → C1 works because PE2's import is right. Import is decided by route targets alone.",
      verify:["show service id {vrfs.c-pe1.service} base  ({routers.pe1.name}: VPRN {vrfs.c-pe1.name}; its vrf-target does not match what {routers.pe2.name} exports)",
        "show router bgp routes vpn-ipv4 {sites.c2.prefix} hunt  ({routers.pe2.name}: advertised with the export target)",
        "show router bgp routes vpn-ipv4 {sites.c2.prefix}  ({routers.pe1.name}: not listed: no VPRN imports it; mp-bgp-keep would keep it ≈, still not imported)",
        "show router {vrfs.c-pe2.service} route-table {hosts.hc1.ip}  ({routers.pe2.name}: via {routers.pe1.loopback}: the other direction is fine)"]},
    "no-sid":{summary:"PE3 has no node SID on its system interface. PE1 receives the VPN-IPv4 route to A3 with next hop 10.0.0.5, but a VPN-IPv4 next hop resolves only through the tunnel table and there is no SR-ISIS tunnel to it: the route stays unresolved, never enters VPRN CUST-A's route table, and PE1 drops the packet. A VPN route alone is not enough; the next hop needs a tunnel.",
      verify:["show router tunnel-table {routers.pe3.loopback}/32  ({routers.pe1.name}: no entry: {routers.pe3.name} advertises no node SID)",
        "show router isis prefix-sids  ({routers.pe1.name}: no SID for {routers.pe3.loopback}/32)",
        "show router bgp routes vpn-ipv4 {sites.a3.prefix} hunt  ({routers.pe1.name}: received, next hop {routers.pe3.loopback} unresolved)"]},
    reroute:{summary:"P1 fails. IS-IS recomputes the path to PE2's system address over the PE1–P2 link; the SR label stays the same because it is global, and P2 is now the penultimate hop. With PE2 itself down, the next hop of its VPN-IPv4 routes no longer resolves in the tunnel table, and the routes are then withdrawn.",
      verify:["show router isis routes {routers.pe2.loopback}/32  ({routers.pe1.name}: via {routers.p2.name} once {routers.p1.name} is down)",
        "show router tunnel-table {routers.pe2.loopback}/32  ({routers.pe1.name}: the same SR label, now to {routers.p2.name})",
        "show router bgp routes vpn-ipv4 {sites.a2.prefix} hunt  ({routers.pe1.name}: with {routers.pe2.name} down the next hop is unresolved, then the route is withdrawn)"]},
  };

  // L3VPN + SR is the default flavor; every other flavor brings its own use cases (and may bring schema, preset rules).
  // A dialect kit (EOS, Junos, SR OS) takes the flavor's eos, junos or sros texts: {packs: {useCaseId: {title?, summary?, verify?, labels?}},
  // unavailable?(preset, cfg) → reason}.
  for (const p of packs) p.flavor="l3vpn";
  const base=Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,entitiesFor});
  const kits=new Map([["l3vpn",base]]);
  // Mapper labels a dialect words its own way: typeLabels {type: label}, schemaLabels {type: {key: label}}.
  const relabel=(kit,texts)=>({typeLabels:{...kit.typeLabels,...(texts.typeLabels??{})},
    schema:Object.fromEntries(Object.entries(kit.schema).map(([type,fields])=>[type,fields.map((x)=>({...x,label:texts.schemaLabels?.[type]?.[x.key]??x.label}))]))});
  // SR OS names for the shared mapper labels (every flavor): Epipe and VPLS services, the system address, SAPs, vc-ids, colon MACs.
  const srosLabels={typeLabels:{xconnects:"Epipe",bridgeDomains:"VPLS service"},
    schemaLabels:{routers:{loopback:"System address (/32)",sidIndex:"Node-SID index"},sites:{interface:"PE port or SAP"},
      xconnects:{pwId:"vc-id"},bridgeDomains:{pwId:"vc-id"},l2hosts:{mac:"MAC (00:50:56:00:01:01)"}}};
  function dialectKit(id,kit,texts,mapCfg,macs=(t)=>t) {
    const why=texts.unavailable??(()=>undefined), {typeLabels,schema}=relabel(kit,texts);
    const dPacks=kit.packs.map((u)=>{
      const o=texts.packs?.[u.id]??{};
      return {...u,title:o.title??u.title,summary:o.summary??u.summary,verify:o.verify??u.verify,presets:u.presets.map((p)=>({...p,label:o.labels?.[p.id]??p.label}))};
    });
    const available=(preset,cfg)=>!why(preset,cfg)&&kit.available(preset,cfg);
    const dKit=Core.useCaseKit({schema,typeLabels,packs:dPacks,available,resolveFlow:kit.resolveFlow,
      entitiesFor:kit.entitiesFor,unavailableReason:(preset,cfg)=>why(preset,cfg)});
    // Verify lines name interfaces and tunnels the dialect's way (Gi0/0/0/1 → Ethernet1 or ge-0/0/1.0), like the walk itself,
    // and MACs the Junos way (colon form; EOS keeps the dotted form).
    return {...dKit,resolve:(template,cfg)=>macs(dKit.resolve(template,mapCfg(cfg)))};
  }
  function forFlavor(id,dialect) {
    const other=dialect==="eos"||dialect==="junos"||dialect==="sros", key=(other?dialect+":":"")+id;
    if (kits.has(key)) return kits.get(key);
    const Flavors=typeof MplsFlavors!=="undefined"?MplsFlavors:require("./flavors.js"), f=Flavors.get(id);
    const Dialects=typeof MplsDialects!=="undefined"?MplsDialects:require("./dialects.js");
    let kit;
    if (dialect==="eos") kit=dialectKit(id,forFlavor(id),f?f.eos??{}:{packs:eos},Dialects.eosConfig);
    else if (dialect==="junos") kit=dialectKit(id,forFlavor(id),f?f.junos??{}:{packs:junos},Dialects.junosConfig,Core.net.colonMacs);
    else if (dialect==="sros") {
      const t=f?f.sros??{}:{packs:sros};
      kit=dialectKit(id,forFlavor(id),{...t,typeLabels:{...srosLabels.typeLabels,...(t.typeLabels??{})},schemaLabels:{...srosLabels.schemaLabels,...(t.schemaLabels??{})}},Dialects.srosConfig,Core.net.colonMacs);
    }
    else if (!f) return base;
    else kit=Core.useCaseKit({schema:{...schema,...(f.schema??{})},typeLabels:{...typeLabels,...(f.typeLabels??{})},
      packs:(f.packs??[]).map((p)=>({...p,flavor:id})),available:f.available??available,resolveFlow:f.resolveFlow??resolveFlow,entitiesFor:f.entitiesFor??entitiesFor});
    kits.set(key,kit);
    return kit;
  }
  return {...base,forFlavor};
})();

if (typeof module!=="undefined") module.exports=MplsPacks;
