"use strict";
// End-to-end technology pack: registers the ACI → L3Out → SD-WAN → branch walk with the Packet Walk core.
// Loads after the ACI and SD-WAN files it uses.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof E2eConfig!=="undefined" ? E2eConfig : require("./config.js");
  const Lab = typeof E2eLab!=="undefined" ? E2eLab : require("./model.js");
  const Packs = typeof E2ePacks!=="undefined" ? E2ePacks : require("./packs.js");
  const byId=(list,id)=>(list??[]).find((item)=>item.id===id);

  Core.registerTech({
    id:"e2e",
    vendor:"Cisco",
    name:"End to end",
    title:"Data centre to branch",
    sample:Config.demo,
    validate:Config.validate,
    trace:Lab.trace,
    useCases:Packs,
    ui:{
      viewLabel:"ACI → SD-WAN",
      tagline:"Follow one packet from a host in the ACI data centre, out of an L3Out into Cisco SD-WAN at the DC edge, across the overlay to a branch, and back: each domain's own decisions and commands, one continuous packet.",
      summary:(cfg,index)=>({title:cfg.aci.tenant+" ↔ "+cfg.sdwan.overlay+" · VRF "+index.vrf.name+" ↔ VPN "+index.vpn.vpn,
        cards:[{title:"Data centre · "+cfg.aci.tenant,info:cfg.aci.leaves.length+" leaves, "+cfg.aci.spines.length+" spines · "+index.l3out.name+" on "+index.aci.leaves.get(index.l3out.leaf).name+
            " advertises "+index.l3out.advertise.map((id)=>index.aci.bds.get(id).name).join(", ")},
          {title:"Hand-off · eBGP",info:index.l3out.port+(index.l3out.vlan?" vlan-"+index.l3out.vlan:"")+" "+index.l3out.ip+" ↔ "+index.sdwan.edges.get(index.handoff.edge).name+" "+
            index.neighbor.interface+(index.neighbor.vlan?"."+index.neighbor.vlan:"")+" "+index.neighbor.ip},
          {title:"WAN · "+cfg.sdwan.overlay,info:cfg.sdwan.edges.map((e)=>e.name).join(", ")+" over "+cfg.sdwan.transports.map((t)=>t.color).join(" and ")}]}),
      focusTargets:(cfg)=>[...cfg.aci.leaves.map(({id,name})=>[id,name]),...cfg.sdwan.edges.map(({id,name})=>[id,name])],
      endpoints:(cfg,index)=>[...cfg.aci.endpoints.map((ep)=>[ep.id,ep.name+" · "+ep.ip+" (DC, "+index.aci.leaves.get(ep.leaf).name+")"]),
        ...cfg.sdwan.endpoints.map((ep)=>{const lan=index.sdwan.lans.get(ep.lan);
          return [ep.id,ep.name+" · "+ep.ip+" ("+index.sdwan.edges.get(lan.edge).name+", VPN "+index.sdwan.vpns.get(lan.vpn).vpn+")"];})],
      // One select for both domains, namespaced: the trace sends each failure to its own segment.
      failable:{label:"Unavailable spine, transport or edge",choices:(cfg)=>[...cfg.aci.spines.map(({id,name})=>["aci:"+id,name+" (ACI)"]),
        ...cfg.sdwan.transports.map(({id,name,color})=>["wan:"+id,name+" ("+color+")"]),...cfg.sdwan.edges.map(({id,name})=>["wan:"+id,name+" (edge)"])]},
      // Context the headers do not carry (addresses and ports are in the packet x-ray).
      flowFacts:(run)=>[["Source",run.source.name],["Destination",run.destination.name],...(run.handoff?[["Hand-off",run.handoff.text]]:[])],
      choices:(of,cfg)=>(Packs.listOf(cfg,of)??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample values with your own, on both sides of the hand-off: hosts, EPGs and BDs, the L3Out and its peer, the external EPG, contracts, edges, TLOCs and VPNs. "+
        "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working. The DC edge's BGP neighbor and the L3Out's routes are derived from the hand-off.",
      editorIntro:"Import or edit the combined JSON: aci (an ACI config, with an L3Out whose advertise lists the BDs the branches may reach), sdwan (an SD-WAN config), and handoffs (one: l3out, edge, vpn, interface). "+
        "The DC edge's BGP neighbor (addresses swapped, the L3Out's VLAN, the advertised BD subnets) and the L3Out's routes (the VPN's prefixes on the other edges) are derived. Valid configurations are saved in this browser.",
      notes:["The end-to-end walk runs the ACI and SD-WAN packs' own traces and joins them at one hand-off: an ACI L3Out (eBGP, a sub-interface on the border leaf) to a service-side sub-interface of the DC edge in one VPN, so one VRF maps to one VPN. "+
        "Every step, fact, command and header stack is the pack's own; only the step where a segment leaves its domain is renamed handoff, the SD-WAN steps get a wan- prefix, and the ACI step that receives from the DC edge is l3out-in. "+
        "The DC edge learns the BD subnets the L3Out advertises (advertise) over eBGP and advertises them into OMP; BGP routes go into OMP with advertise bgp under OMP, and it advertises to the fabric what it learns from OMP in that VPN (redistribute omp in the BGP VRF address family: the other edges' prefixes), not its connected LANs. "+
        "The fabric classifies the branch prefixes with an external EPG (Branches), and policy runs where ACI runs it: on the leaf with the endpoint. The SD-WAN data policy runs on the branch edges only (its site-list). "+
        "AS numbers, BGP attributes and timers, route maps, the eBGP next-hop on the L3Out, OMP route preference, and the border leaf's own forwarding of BGP-learned prefixes to other leaves (MP-BGP) are summarised, not modelled step by step.",
        "Not modelled (v1): a firewall between the L3Out and the DC edge, route leaking between VRFs or VPNs, more than one hand-off (VPN 20 is not handed off, so VPN 20 hosts are not reachable from the DC), OSPF or static routing on the hand-off, GRE or a DC edge pair, and NAT. "+
        "The sample is built from the ACI and SD-WAN samples; its SD-WAN Internet TLOCs are moved to 198.18.0.0/24 so no address is used twice. TTL decrements at each routed hop (branch edge, DC edge, border leaf, compute leaf) are not shown in the packet x-ray."],
      links:[["Cisco ACI L3Out guide","https://www.cisco.com/c/en/us/solutions/collateral/data-center-virtualization/application-centric-infrastructure/guide-c07-743150.html"],
        ["Cisco Catalyst SD-WAN routing configuration guide (OMP, BGP)","https://www.cisco.com/c/en/us/td/docs/routers/sdwan/configuration/routing/ios-xe-17/routing-book-xe.html"]],
    },
  });
})();
