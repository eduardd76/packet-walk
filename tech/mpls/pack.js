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
  const make=(dialect)=>{
  const eos=dialect==="eos";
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
      tagline:"Follow a customer packet across a provider core: the VRF, the VPNv4 route and its route targets, the two labels the ingress PE pushes, the swaps, PHP, and the VPN label the egress PE reads.",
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
        {key:"ldp",label:"Transport LDP instead of SR",default:false,title:eos?"Use LDP labels (local to each router) instead of SR prefix-SID labels. With both running, EOS tunnel-RIB preference decides which tunnel resolves the next hop; LDP is commonly preferred by default ≈":"Use LDP labels (local to each router) instead of SR prefix-SID labels. With both running, IOS XR prefers LDP unless segment-routing mpls sr-prefer is set"},
        {key:"explicitNull",label:"Explicit-null (no PHP)",default:false,title:"The egress PE advertises explicit-null: the penultimate hop swaps to label 0 instead of popping"}],
      // Context the headers do not carry (labels and addresses are in the packet x-ray).
      flowFacts:(run)=>[["VRF",run.vrfName+" on "+run.srcPeName+" · RD "+run.rd],["Route targets","import "+run.importRts+" · export "+run.exportRts],
        ["Transport",run.transport],["Destination",run.host]],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample values with your own: host addresses, site prefixes and PE interfaces, RDs and route targets, router loopbacks and prefix-SID indexes. "+
        "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working.",
      editorIntro:"Import a Packet Walk MPLS JSON file or edit it below: asn, srgb (base, size), routers (role PE or P, loopback, prefix-SID index, ldp), IS-IS links with metrics, "+
        "vrfs (one VRF on one PE: name, rd, import and export route targets, labelMode per-prefix or per-vrf), sites (VRF, PE interface, prefix) and hosts. Valid configurations are saved in this browser.",
      notes:eos?EOS_NOTES:["The MPLS pack models an IOS XR provider core: PE and P routers in one IS-IS level, SR-MPLS with a uniform SRGB (label = SRGB base + prefix-SID index, the same on every router), or LDP for comparison (each router binds its own local label, so the label changes at every hop), and MP-BGP VPNv4 between the PEs. "+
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
      links:[...(eos?[["Arista EOS user manual","https://www.arista.com/en/um-eos"]]:[]),["RFC 4364: BGP/MPLS IP Virtual Private Networks","https://www.rfc-editor.org/rfc/rfc4364"],
        ["RFC 8660: Segment Routing with the MPLS data plane","https://www.rfc-editor.org/rfc/rfc8660"],
        ["RFC 3032: MPLS label stack encoding","https://www.rfc-editor.org/rfc/rfc3032"],
        ["RFC 3443: TTL processing in MPLS networks","https://www.rfc-editor.org/rfc/rfc3443"]],
    },
  };

  // Flavors: L3VPN + SR (this file's walk) and every registered flavor. A variant keeps the lab, sample and storage;
  // it changes the walk (flow.flavor), the use cases, the title and the notes (EOS notes come from the flavor's eos).
  const flavors=[["l3vpn","L3VPN + SR"],...Flavors.list().map((f)=>[f.id,f.label])];
  const variant=(id)=>{
    const f=Flavors.get(id);
    if (!f) return {...base,flavor:"l3vpn",flavorLabel:"L3VPN + SR",flavors,forFlavor:variant};
    const endpoints=f.endpoints&&eos?(cfg,index)=>f.endpoints(cfg,index).map(([k,label])=>[k,Dialects.eosText(label)]):f.endpoints??base.ui.endpoints;
    const links=f.links?[...(eos?[["Arista EOS user manual","https://www.arista.com/en/um-eos"]]:[]),...f.links]:base.ui.links;
    const ui={...base.ui,tagline:f.tagline??base.ui.tagline,notes:(eos?f.eos?.notes:null)??f.notes??base.ui.notes,links,
      options:f.options??[],failable:f.failable??base.ui.failable,flowFacts:f.flowFacts??(()=>[]),endpoints};
    return {...base,flavor:id,flavorLabel:f.label,title:f.title??base.title,flavors,forFlavor:variant,ui,
      trace:(cfg,index,flow)=>Lab.trace(cfg,index,{...flow,flavor:id,dialect}),useCases:Packs.forFlavor(id,dialect)};
  };
  return {...base,flavors,forFlavor:variant};
  };
  // Vendor dialects: the same lab, walks and use cases; the words and commands change. IOS XR is the default.
  const variants={iosxr:make("iosxr"),eos:make("eos")};
  Core.registerTech({...variants.iosxr,forDialect:(d)=>variants[d]??variants.iosxr});
})();
