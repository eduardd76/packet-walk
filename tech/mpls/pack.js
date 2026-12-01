"use strict";
// MPLS L3VPN + SR technology pack: registers the provider-core model with the Packet Walk core.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof MplsConfig!=="undefined" ? MplsConfig : require("./config.js");
  const Lab = typeof MplsLab!=="undefined" ? MplsLab : require("./model.js");
  const Packs = typeof MplsPacks!=="undefined" ? MplsPacks : require("./packs.js");
  const Flavors = typeof MplsFlavors!=="undefined" ? MplsFlavors : require("./flavors.js");
  // In Node the flavor files register themselves when required; in the browser index.html loads them before this file.
  if (typeof module!=="undefined") for (const f of ["te","rsvp","l2vpn"]) {
    try { require("./"+f+".js"); } catch (e) { if (e.code!=="MODULE_NOT_FOUND") throw e; }
  }

  const base={
    id:"mpls",
    vendor:"Cisco",
    name:"MPLS",
    title:"MPLS L3VPN Provider Core",
    sample:Config.demo,
    validate:Config.validate,
    trace:Lab.trace,
    useCases:Packs,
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
        {key:"ldp",label:"Transport LDP instead of SR",default:false,title:"Use LDP labels (local to each router) instead of SR prefix-SID labels. With both running, IOS XR prefers LDP unless segment-routing mpls sr-prefer is set"},
        {key:"explicitNull",label:"Explicit-null (no PHP)",default:false,title:"The egress PE advertises explicit-null: the penultimate hop swaps to label 0 instead of popping"}],
      // Context the headers do not carry (labels and addresses are in the packet x-ray).
      flowFacts:(run)=>[["VRF",run.vrfName+" on "+run.srcPeName+" · RD "+run.rd],["Route targets","import "+run.importRts+" · export "+run.exportRts],
        ["Transport",run.transport],["Destination",run.host]],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample values with your own: host addresses, site prefixes and PE interfaces, RDs and route targets, router loopbacks and prefix-SID indexes. "+
        "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working.",
      editorIntro:"Import a Packet Walk MPLS JSON file or edit it below: asn, srgb (base, size), routers (role PE or P, loopback, prefix-SID index, ldp), IS-IS links with metrics, "+
        "vrfs (one VRF on one PE: name, rd, import and export route targets, labelMode per-prefix or per-vrf), sites (VRF, PE interface, prefix) and hosts. Valid configurations are saved in this browser.",
      notes:["The MPLS pack models an IOS XR provider core: PE and P routers in one IS-IS level, SR-MPLS with a uniform SRGB (label = SRGB base + prefix-SID index, the same on every router), or LDP for comparison (each router binds its own local label, so the label changes at every hop), and MP-BGP VPNv4 between the PEs. "+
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
      links:[["RFC 4364: BGP/MPLS IP Virtual Private Networks","https://www.rfc-editor.org/rfc/rfc4364"],
        ["RFC 8660: Segment Routing with the MPLS data plane","https://www.rfc-editor.org/rfc/rfc8660"],
        ["RFC 3032: MPLS label stack encoding","https://www.rfc-editor.org/rfc/rfc3032"],
        ["RFC 3443: TTL processing in MPLS networks","https://www.rfc-editor.org/rfc/rfc3443"]],
    },
  };

  // Flavors: L3VPN + SR (this file's walk) and every registered flavor. A variant keeps the lab, sample and storage;
  // it changes the walk (flow.flavor), the use cases, the title and the notes.
  const flavors=[["l3vpn","L3VPN + SR"],...Flavors.list().map((f)=>[f.id,f.label])];
  const variant=(id)=>{
    const f=Flavors.get(id);
    if (!f) return {...base,flavor:"l3vpn",flavorLabel:"L3VPN + SR",flavors,forFlavor:variant,useCases:Packs.forFlavor("l3vpn")};
    const ui={...base.ui,tagline:f.tagline??base.ui.tagline,notes:f.notes??base.ui.notes,links:f.links??base.ui.links,
      options:f.options??[],failable:f.failable??base.ui.failable,flowFacts:f.flowFacts??(()=>[]),endpoints:f.endpoints??base.ui.endpoints};
    return {...base,flavor:id,flavorLabel:f.label,title:f.title??base.title,flavors,forFlavor:variant,ui,
      trace:(cfg,index,flow)=>Lab.trace(cfg,index,{...flow,flavor:id}),useCases:Packs.forFlavor(id)};
  };
  Core.registerTech({...base,flavors,forFlavor:variant});
})();
