"use strict";
// MPLS L3VPN + SR technology pack: registers the provider-core model with the Packet Walk core.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof MplsConfig!=="undefined" ? MplsConfig : require("./config.js");
  const Lab = typeof MplsLab!=="undefined" ? MplsLab : require("./model.js");
  const Packs = typeof MplsPacks!=="undefined" ? MplsPacks : require("./packs.js");
  const Flavors = typeof MplsFlavors!=="undefined" ? MplsFlavors : require("./flavors.js");
  const Dialects = typeof MplsDialects!=="undefined" ? MplsDialects : require("./dialects.js");
  // In Node the flavor files register themselves when required; in the browser index.html loads them before this file.
  if (typeof module!=="undefined") for (const f of ["te","rsvp","l2vpn"]) {
    try { require("./"+f+".js"); } catch (e) { if (e.code!=="MODULE_NOT_FOUND") throw e; }
  }

  const EOS_NOTES=["In Arista EOS mode (7280R and 7500R class routers) the same provider core is shown with EOS words and commands: PE and P routers in one IS-IS level, SR-MPLS with a uniform SRGB "+
      "(label = SRGB base + the node-segment index under interface Loopback0, the same on every router). The lab's SRGB base 16000 assumes `mpls label range isis-sr 16000 <size>`; the EOS default base is 900000, and dynamic labels (LDP, RSVP, VPN, adjacency SIDs) start at 100000 — the twin keeps the lab's illustrative values. Or LDP for comparison (each router binds its own local label, so the label changes at every hop), and MP-BGP VPN-IPv4 between the PEs. "+
      "A VRF is vrf instance NAME; its rd and route-target import/export vpn-ipv4 are set under vrf NAME in router bgp, and the CE-facing interface (vrf NAME) picks it. A VPN-IPv4 route carries the RD (which only makes the route unique), the export route targets (which decide which VRFs import it), the egress PE's loopback as next hop, and the VPN label. "+
      "P routers hold no VRFs and no customer routes: they swap the top label only. The penultimate hop pops the transport label (PHP, implicit-null) or swaps it to 0 (explicit-null); the VPN label always reaches the egress PE, which pops it and forwards to the CE directly (per-prefix label: the twin's mode for CUST-A; EOS allocates one VPN label per VRF by default ≈) or after an IP lookup in the VRF (per-VRF label). "+
      "TTL follows the uniform model: the ingress PE copies the IP TTL into the labels, P routers decrement only the label TTL, and the egress PE writes it back to the IP header.",
    "Simplifications: IS-IS SPF with metrics only; of equal-cost paths the twin keeps the first one found (a real router would load-share across them; the twin says so and draws the first). SR works when SR is enabled on every router on the path and the egress PE's loopback has a prefix-SID; transit routers need no SID of their own. "+
      "With SR and no prefix-SID for the next hop there is no IS-IS SR tunnel to it, and the twin stops at the ingress to show where the LSP is missing. With LDP, a router on the path without LDP breaks the LSP: the router before it has no outgoing label; the twin removes the whole stack there, and the next router drops the plain IP packet (no customer route in its default VRF). "+
      "When SR and LDP both run, one tunnel resolves the next hop (EOS tunnel-RIB preference decides which tunnel resolves the next hop; LDP is commonly preferred by default ≈); the twin uses one or the other. VPN and LDP label values are deterministic but illustrative; SR labels, the S bit, push, swap and pop are exact. TC is shown as 0. One VRF may use the same RD on several PEs; two VRFs may not share one. "+
      "Interface names follow EOS (Ethernet1, Ethernet4.100 for a subinterface, Port-Channel10); the lab file keeps the names it was written with, and the twin shows each as its EOS name. The CE is not drawn and no PE-CE protocol is modelled: a site prefix stands for what the CE advertises. A route reflector, if any, is not drawn. "+
      "Not modelled: TI-LFA here (see the SR-TE + TI-LFA flavor), SRv6, Flex-Algo, anycast SIDs, SR/LDP interworking, BGP multipath and multihoming, inter-AS options, route leaking between VRFs, multicast VPN, IPv6 (6PE/6VPE), QoS and MTU. "+
      "Commands follow EOS (show bgp vpn-ipv4, show ip route vrf, show mpls lfib route, show isis segment-routing, show mpls ldp bindings); output wording varies between releases, and commands marked ≈ quote their output from memory."];
  const JUNOS_NOTES=["In Juniper Junos mode (MX routers, Junos 23.x) the same provider core is shown with Junos words and commands: PE and P routers in one IS-IS level, SR-MPLS with a uniform SRGB (label = SRGB base + the prefix-SID index of lo0.0, the same on every router; the lab's base 16000 assumes source-packet-routing srgb start-label 16000 index-range 8000 under protocols isis), "+
      "or LDP for comparison (each router binds its own label, so the label changes at every hop), and MP-BGP family inet-vpn unicast between the PEs. A VRF is a routing instance (instance-type vrf, route-distinguisher, vrf-target or vrf-import and vrf-export policies) that lists its CE-facing interface; its routes are in CUST-A.inet.0. "+
      "Received VPN routes sit in bgp.l3vpn.0, and a PE keeps only those that some vrf-import accepts (keep all under the BGP group keeps the rest). BGP resolves their protocol next hop in inet.3 only: an LSP (SR, LDP or RSVP) to the egress PE's lo0.0 must exist, otherwise the route is hidden (Unusable next hop) and never becomes active in the VRF. A route in inet.0 alone is not enough. "+
      "P routers hold no routing instances and no customer routes: they switch on mpls.0, which lists each label and its (S=0) twin. The penultimate hop pops the transport label (PHP, the default) or swaps it to 0 (explicit-null: source-packet-routing explicit-null for SR, protocols ldp explicit-null for LDP, protocols mpls explicit-null for RSVP). "+
      "The VPN label always reaches the egress PE. By default Junos allocates one VPN label per next hop (per CE), which the twin shows as its per-prefix mode: pop and send straight to the CE, no IP lookup. vrf-table-label gives one label per VRF (the twin's per-vrf mode): the label points at an lsi logical interface and the PE does an IP lookup in the VRF. "+
      "TTL follows the uniform model, the Junos default: the ingress PE copies the IP TTL into the labels, P routers decrement only the label TTL, and the egress PE writes it back to the IP header. With no-propagate-ttl under protocols mpls the core hops would disappear from a customer's traceroute.",
    "Simplifications: IS-IS SPF with metrics only; of equal-cost paths the twin keeps the first one found (a real router load-shares only with a per-packet load-balance export policy in routing-options forwarding-table; the twin says so and draws the first). SR works when SR is enabled on every router on the path and the egress PE's lo0.0 has a prefix-SID; transit routers need no SID of their own. "+
      "With SR and no prefix-SID for the next hop there is no L-ISIS route in inet.3, so the VPN route is hidden and the ingress PE has nothing to forward with: the twin stops there. "+
      "LDP uses ordered control on Junos: a router advertises a label for a FEC only when it is the egress for it or already holds a label from its downstream neighbour. A router on the path without LDP therefore leaves no binding upstream at all: the ingress PE has no LDP route in inet.3, the VPN route is hidden, and the twin stops at the ingress PE instead of somewhere in the core. "+
      "When SR and LDP both run, both put a route in inet.3 and the lower preference wins: LDP (9) over L-ISIS (14) by default ≈; the twin uses one or the other. "+
      "VPN and LDP label values are deterministic but illustrative (an MX allocates dynamic labels from 299776 and up ≈; the twin keeps the lab's values); SR labels, the S bit, push, swap and pop are exact. TC is shown as 0. One VRF may use the same route distinguisher on several PEs; two VRFs may not share one. "+
      "Interface names follow Junos (ge-0/0/1.0, always with the unit; ae10.0 for a bundle); the lab file keeps the names it was written with. The CE is not drawn and no PE-CE protocol is modelled: a site prefix stands for what the CE advertises. A route reflector, if any, is not drawn. "+
      "Not modelled: TI-LFA here (see the SR-TE + TI-LFA flavor), SRv6, Flex-Algo, anycast SIDs, SR and LDP interworking (mapping server), BGP multipath and multihoming, inter-AS options, route leaking between routing instances (rib-groups, auto-export), multicast VPN, IPv6 (6PE, 6VPE), class of service and MTU. "+
      "Commands follow Junos operational mode (show route instance, show route table CUST-A.inet.0, show route table bgp.l3vpn.0, show route table inet.3, show ldp database, show route table mpls.0, show route forwarding-table vpn); output wording varies between releases, and commands marked ≈ quote their output from memory."];
  const SROS_NOTES=["In Nokia SR OS mode (7750 SR, MD-CLI, SR OS 24.x) the same provider core is shown with SR OS words and commands: PE and P routers in one IS-IS instance (isis 0), SR-MPLS with a uniform SRGB "+
      "(label = SRGB start + the node-SID index of the system interface, interface \"system\" ipv4-node-sid index n, the same on every router; the lab's 16000 assumes mpls-labels sr-labels start 16000 end 23999 with segment-routing prefix-sid-range global under IS-IS, which requires mpls-labels static-label-range 15968 (static labels 32–15999), a change that needs a reboot), "+
      "or LDP for comparison (each router binds its own label, so the label changes at every hop), and MP-BGP VPN-IPv4 between the PEs. Everything is a service: a VRF is a VPRN (vprn \"CUST-A\" service-id 100 customer \"1\", the twin takes the service ID from the RD's assigned number) with route-distinguisher and vrf-target (or vrf-import and vrf-export policies) under bgp-ipvpn mpls, and the CE is reached through interface \"to-ce-<site>\" bound to a SAP (1/1/c1/1, or 1/1/c4/1:100 with a dot1q tag). "+
      "A PE keeps only the VPN-IPv4 routes some VPRN imports (mp-bgp-keep keeps the rest ≈). A VPN-IPv4 next hop resolves only through the tunnel table, never the route table: the VPRN needs auto-bind-tunnel with resolution filter and a resolution-filter that allows the tunnel type (sr-isis true, ldp true, rsvp true, sr-policy true); with the default resolution none ≈ nothing resolves and the route is unusable. "+
      "Of several tunnels to one next hop the lowest tunnel-table preference wins: RSVP 7, SR-TE 8, LDP 9, SR-OSPF 10 ≈, SR-ISIS 11, so with both LDP and SR, LDP wins unless tunnel-table-pref is lowered under IS-IS segment-routing. "+
      "P routers hold no VPRNs and no customer routes: they swap the top label only. The lab's PHP reads as implicit-null-label enabled for LDP and RSVP (disabled by default, which gives ultimate-hop popping); SR-ISIS node SIDs always request PHP on SR OS ≈. The lab's explicit-null option keeps label 0; SR OS's own non-PHP form keeps a real transport label to the egress ≈. "+
      "The VPN label always reaches the egress PE. SR OS allocates one service label per VPRN by default (label-mode vrf: pop, then an IP lookup in the VPRN; the twin's per-vrf mode); the twin's per-prefix mode reads as label-mode next-hop (one label per CE next hop, no lookup). "+
      "TTL follows the uniform model: the ingress PE copies the IP TTL into the labels, P routers decrement only the label TTL, and the egress PE writes it back to the IP header; on SR OS that is ttl-propagate vprn-local all (the default, vc-only, hides the core hops from a customer's traceroute).",
    "Simplifications: IS-IS SPF with metrics only; of equal-cost paths the twin keeps the first one found (a real router would load-share across them; the twin says so and draws the first). SR works when SR is enabled on every router on the path and the egress PE's system interface has a node SID; transit routers need no SID of their own. "+
      "With SR and no node SID for the next hop there is no SR-ISIS tunnel to it, the VPN-IPv4 route stays unresolved, and the ingress PE drops the packet itself. "+
      "LDP uses ordered control on SR OS (with liberal label retention): a router advertises a label for a FEC only when it is the egress for it or already holds a label from its downstream neighbour, and by default LDP originates only the system address. A router on the path without LDP therefore leaves no binding upstream at all: the ingress PE has no LDP tunnel, the VPN-IPv4 route is unresolved, and the twin stops at the ingress PE instead of somewhere in the core. "+
      "VPN and LDP label values are deterministic but illustrative (SR OS allocates dynamic labels downward from 524287, and the twin shows them that way ≈); SR labels, the S bit, push, swap and pop are exact. TC is shown as 0. One VRF may use the same route distinguisher on several PEs; two VRFs may not share one. "+
      "Port names follow SR OS connector ports (1/1/c1/1, with the dot1q tag after a colon for a SAP, lag-10 for a bundle); the lab file keeps the names it was written with, and a lab with a port 0 keeps its own names. The CE is not drawn and no PE-CE protocol is modelled: a site prefix stands for what the CE advertises. A route reflector, if any, is not drawn. "+
      "Not modelled: TI-LFA here (see the SR-TE + TI-LFA flavor), SRv6, Flex-Algo, anycast SIDs, SR and LDP interworking (mapping server), BGP multipath and multihoming, inter-AS options, route leaking between VPRNs, multicast VPN, IPv6 (6VPE), QoS and MTU. "+
      "Commands follow SR OS show commands, the same in MD-CLI and classic CLI (show service id 100 base, show router 100 route-table, show router bgp routes vpn-ipv4, show router tunnel-table, show router fp-tunnel-table 1, show router ldp bindings active, show router isis prefix-sids); output wording varies between releases, and commands marked ≈ quote their output from memory."];
  const SROS_LINK=["Nokia SR OS documentation (MPLS Guide, Layer 3 and Layer 2 Services Guides)","https://documentation.nokia.com/sr/"];
  const JUNOS_LINK=["Junos OS MPLS Applications User Guide","https://www.juniper.net/documentation/us/en/software/junos/mpls/index.html"];
  const make=(dialect)=>{
  const eos=dialect==="eos", junos=dialect==="junos", sros=dialect==="sros";
  const vendorLinks=eos?[["Arista EOS user manual","https://www.arista.com/en/um-eos"]]:junos?[JUNOS_LINK]:sros?[SROS_LINK]:[];
  const base={
    id:"mpls",
    dialect,
    dialects:Dialects.list,
    name:"MPLS",
    title:"MPLS L3VPN Provider Core",
    sample:Config.demo,
    validate:Config.validate,
    trace:(cfg,index,flow)=>Lab.trace(cfg,index,{...flow,dialect}),
    useCases:Packs.forFlavor("l3vpn",dialect),
    ui:{
      viewLabel:"PROVIDER CORE",
      tagline:sros?"Follow a customer packet across a provider core: the VPRN service and its SAP, the VPN-IPv4 route and its targets, the tunnel table that resolves its next hop, the two labels the ingress PE pushes, the swaps, PHP, and the service label the egress PE reads.":junos?"Follow a customer packet across a provider core: the routing instance, the VPN route (inet-vpn) in bgp.l3vpn.0 and its targets, the two labels the ingress PE pushes, the swaps, PHP, and the VPN label the egress PE reads.":"Follow a customer packet across a provider core: the VRF, the VPNv4 route and its route targets, the two labels the ingress PE pushes, the swaps, PHP, and the VPN label the egress PE reads.",
      summary:(cfg)=>({title:cfg.name+" · AS "+cfg.asn+" · "+cfg.routers.length+" routers",
        cards:[...new Set(cfg.vrfs.map((v)=>v.name))].map((name)=>({title:"VRF "+name,
          info:cfg.vrfs.filter((v)=>v.name===name).map((v)=>(cfg.routers.find((r)=>r.id===v.pe)?.name??v.pe)+" RD "+v.rd+" "+
            cfg.sites.filter((s)=>s.vrf===v.id).map((s)=>s.prefix).join(", ")).join(" / ")}))}),
      focusTargets:(cfg)=>cfg.routers.map(({id,name})=>[id,name]),
      endpoints:(cfg,index)=>cfg.hosts.map((h)=>{
        const vrf=index.vrfs.get(index.sites.get(h.site).vrf);
        return [h.id,h.name+" · "+h.ip+" ("+index.routers.get(vrf.pe).name+", "+vrf.name+")"];
      }),
      failable:{label:"Unavailable router",choices:(cfg)=>cfg.routers.map(({id,name,role})=>[id,name+" ("+role+")"])},
      options:[
        {key:"ldp",label:"Transport LDP instead of SR",default:false,title:sros?"Use LDP labels (local to each router) instead of SR node-SID labels. With both running, both are in the tunnel table and the lower preference wins: LDP (9) over SR-ISIS (11), unless tunnel-table-pref is lowered under IS-IS segment-routing":eos?"Use LDP labels (local to each router) instead of SR prefix-SID labels. With both running, EOS tunnel-RIB preference decides which tunnel resolves the next hop; LDP is commonly preferred by default ≈":junos?"Use LDP labels (local to each router) instead of SR prefix-SID labels. With both running, both install a route in inet.3 and the lower preference wins: LDP (9) over L-ISIS (14) by default ≈":"Use LDP labels (local to each router) instead of SR prefix-SID labels. With both running, IOS XR prefers LDP unless segment-routing mpls sr-prefer is set"},
        {key:"explicitNull",label:"Explicit-null (no PHP)",default:false,title:sros?"The penultimate hop swaps to label 0 instead of popping (the lab's explicit-null); SR OS's own non-PHP form keeps a real transport label to the egress (implicit-null-label disabled, the default)":junos?"The egress PE advertises explicit-null (source-packet-routing explicit-null for SR, protocols ldp explicit-null for LDP): the penultimate hop swaps to label 0 instead of popping":"The egress PE advertises explicit-null: the penultimate hop swaps to label 0 instead of popping"}],
      // Context the headers do not carry (labels and addresses are in the packet x-ray).
      flowFacts:(run)=>[["VRF",run.vrfName+" on "+run.srcPeName+" · RD "+run.rd],["Route targets","import "+run.importRts+" · export "+run.exportRts],
        ["Transport",run.transport],["Destination",run.host]],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample values with your own: host addresses, site prefixes and PE interfaces, RDs and route targets, "+(sros?"system addresses and node-SID indexes. ":"router loopbacks and prefix-SID indexes. ")+
        "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working.",
      editorIntro:"Import a Packet Walk MPLS JSON file or edit it below: asn, srgb (base, size), routers (role PE or P, loopback, prefix-SID index, ldp), IS-IS links with metrics, "+
        "vrfs (one VRF on one PE: name, rd, import and export route targets, labelMode per-prefix or per-vrf), sites (VRF, PE interface, prefix) and hosts. Valid configurations are saved in this browser.",
      notes:eos?EOS_NOTES:junos?JUNOS_NOTES:sros?SROS_NOTES:["The MPLS pack models an IOS XR provider core: PE and P routers in one IS-IS level, SR-MPLS with a uniform SRGB (label = SRGB base + prefix-SID index, the same on every router), or LDP for comparison (each router binds its own local label, so the label changes at every hop), and MP-BGP VPNv4 between the PEs. "+
        "The CE-facing interface picks the VRF. A VPNv4 route carries the RD (which only makes the route unique), the export route targets (which decide which VRFs import it), the egress PE's loopback as next hop, and the VPN label. P routers hold no VRFs and no customer routes: they swap the top label only. "+
        "The penultimate hop pops the transport label (PHP, implicit-null) or swaps it to 0 (explicit-null); the VPN label always reaches the egress PE, which pops it and forwards to the CE directly (per-prefix label) or after an IP lookup in the VRF (per-VRF label). "+
        "TTL follows the uniform model (the IOS XR default): the ingress PE copies the IP TTL into the labels, P routers decrement only the label TTL, and the egress PE writes it back to the IP header. With mpls ip-ttl-propagate disable the core hops would disappear from a customer's traceroute.",
        "Simplifications: IS-IS SPF with metrics only; of equal-cost paths the twin keeps the first one found (a real router would load-share across equal-cost paths; the twin says so and draws the first). Every router is assumed SR-capable: SR works when SR is enabled on every router on the path and the egress PE's loopback has a prefix-SID; transit routers need no SID of their own. The SRGB is uniform and starts at 16000 or more (IOS XR). "+
        "With SR and no prefix-SID for the next hop, real routers typically forward with only the VPN label; the first P drops it, or misforwards it if it has bound that value locally. The twin stops at the ingress to show where the LSP is missing. "+
        "With LDP, a router on the path without LDP breaks the LSP: the router before it has an Unlabelled entry. On IOS (No Label) the whole stack is removed; the twin models that. The next router then gets a plain IP packet on a core interface, which it looks up in its global table → drop. "+
        "When SR and LDP both run, IOS XR prefers LDP labels unless segment-routing mpls sr-prefer is set; the twin uses one or the other. "+
        "VPN and LDP label values are deterministic but illustrative (each router allocates its own from 24000); SR labels, the S bit, push, swap and pop are exact. TC is shown as 0. One VRF may use the same RD on several PEs; two VRFs may not share one. "+
        "The CE is not drawn and no PE-CE protocol is modelled: a site prefix stands for what the CE advertises, reached via the CE on the PE interface. A route reflector, if any, is not drawn: it changes who sends the update, not the next hop or the label. "+
        "Not modelled: TI-LFA and other fast reroute, SRv6, SR-TE policies and Flex-Algo, adjacency and anycast SIDs, SR/LDP interworking (mapping server), BGP best-path between several PEs advertising the same site (multihoming), route reflector clusters, inter-AS options, route leaking between VRFs on the same PE, multicast VPN, IPv6 and 6VPE, QoS models, and MTU. "+
        "Commands follow IOS XR (show bgp vpnv4 unicast, show mpls forwarding, show cef vrf); IOS XE and Junos equivalents are given in the explanation, and output may differ between releases."],
      links:[...vendorLinks,["RFC 4364: BGP/MPLS IP Virtual Private Networks","https://www.rfc-editor.org/rfc/rfc4364"],
        ["RFC 8660: Segment Routing with the MPLS data plane","https://www.rfc-editor.org/rfc/rfc8660"],
        ["RFC 3032: MPLS label stack encoding","https://www.rfc-editor.org/rfc/rfc3032"],
        ["RFC 3443: TTL processing in MPLS networks","https://www.rfc-editor.org/rfc/rfc3443"]],
    },
  };

  // Flavors: L3VPN + SR (this file's walk) and every registered flavor. A variant keeps the lab, sample and storage;
  // it changes the walk (flow.flavor), the use cases, the title and the notes (EOS, Junos and SR OS notes and option titles come from the flavor's eos, junos and sros).
  const flavors=[["l3vpn","L3VPN + SR"],...Flavors.list().map((f)=>[f.id,f.label])];
  const variant=(id)=>{
    const f=Flavors.get(id);
    if (!f) return {...base,flavor:"l3vpn",flavorLabel:"L3VPN + SR",flavors,forFlavor:variant};
    // Endpoint labels name interfaces the dialect's way, and on Junos MACs in colon form.
    const named=eos?Dialects.eosText:junos?(t)=>Core.net.colonMacs(Dialects.junosText(t)):sros?(t)=>Core.net.colonMacs(Dialects.srosText(t)):null,
      texts=eos?f.eos:junos?f.junos:sros?f.sros:null;
    const endpoints=f.endpoints&&named?(cfg,index)=>f.endpoints(cfg,index).map(([k,label])=>[k,named(label)]):f.endpoints??base.ui.endpoints;
    const links=f.links?[...vendorLinks,...f.links]:base.ui.links;
    const ui={...base.ui,tagline:texts?.tagline??f.tagline??base.ui.tagline,notes:texts?.notes??f.notes??base.ui.notes,links,
      options:texts?.options??f.options??[],failable:f.failable??base.ui.failable,flowFacts:f.flowFacts??(()=>[]),endpoints};
    return {...base,flavor:id,flavorLabel:f.label,title:f.title??base.title,flavors,forFlavor:variant,ui,
      trace:(cfg,index,flow)=>Lab.trace(cfg,index,{...flow,flavor:id,dialect}),useCases:Packs.forFlavor(id,dialect)};
  };
  return {...base,flavors,forFlavor:variant};
  };
  // Vendor dialects: the same lab, walks and use cases; the words and commands change. IOS XR is the default.
  const variants={iosxr:make("iosxr"),eos:make("eos"),junos:make("junos"),sros:make("sros")};
  Core.registerTech({...variants.iosxr,forDialect:(d)=>variants[d]??variants.iosxr});
})();
