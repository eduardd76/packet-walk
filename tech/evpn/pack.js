"use strict";
// VXLAN BGP EVPN technology pack: registers the EVPN model with the Packet Walk core.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof EvpnConfig!=="undefined" ? EvpnConfig : require("./config.js");
  const Lab = typeof EvpnLab!=="undefined" ? EvpnLab : require("./model.js");
  const Packs = typeof EvpnPacks!=="undefined" ? EvpnPacks : require("./packs.js");

  Core.registerTech({
    id:"evpn",
    name:"VXLAN EVPN",
    title:"VXLAN EVPN Fabric",
    sample:Config.demo,
    validate:Config.validate,
    trace:Lab.trace,
    useCases:Packs,
    ui:{
      viewLabel:"VXLAN EVPN FABRIC",
      tagline:"Follow a packet through VTEPs, VNIs, and the BGP EVPN routes that tell each leaf where every host is.",
      summary:(cfg,index)=>({title:cfg.fabric+" · "+cfg.vnis.length+(cfg.vnis.length===1?" VNI":" VNIs"),
        cards:cfg.vrfs.map((vrf)=>({title:vrf.name+" · L3VNI "+vrf.l3vni,
          info:cfg.vnis.filter((v)=>v.vrf===vrf.id).map((v)=>v.name+" · VLAN "+v.vlan+" · VNI "+v.vni).join(" / ")||"No L2VNIs"}))}),
      focusTargets:(cfg)=>cfg.leaves.map(({id,name})=>[id,name]),
      endpoints:(cfg,index)=>cfg.endpoints.map((ep)=>[ep.id,ep.name+" · "+ep.ip+" ("+index.leaves.get(ep.leaf).name+")"]),
      traffic:[["unicast","IP unicast"],["arp","ARP request"]],
      noPorts:["arp"],
      failable:{label:"Unavailable spine",choices:(cfg)=>cfg.spines.map(({id,name})=>[id,name])},
      options:[{key:"learned",label:"Destination learned (EVPN route received)",default:true,
        title:"When off, no leaf has advertised the destination yet: bridged traffic is flooded as unknown unicast, and routed traffic triggers a glean ARP."}],
      flowFacts:(run)=>[["Source",run.source.ip+" · VNI "+run.source.vni.vni],["Destination",run.destination.ip+" · VNI "+run.destination.vni.vni],
        run.traffic==="arp"?["Packet","ARP request · who has "+run.arpTarget+"?"]:["Protocol",run.protocol+" "+run.srcPort+" → "+run.dstPort]],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name]),
      mapperIntro:"Replace the sample values with your own: host names, addresses, VLANs, VNIs, VTEP addresses and router MACs. "+
        "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working.",
      editorIntro:"Import a Packet Walk EVPN JSON file or edit it below: leaves (VTEP and router MAC), spines, links, VRFs with their L3VNI, L2VNIs, and hosts. Valid configurations are saved in this browser.",
      notes:["The EVPN pack models an NX-OS-style VXLAN BGP EVPN fabric: access ports in one VLAN per L2VNI, a distributed anycast gateway on every leaf, symmetric IRB with one L3VNI per VRF, and BGP EVPN route types 2 (MAC/IP) and 3 (inclusive multicast). Spines route the underlay and act as EVPN route reflectors; they never look inside VXLAN. Remote hosts are learned only from BGP EVPN routes, never from the data plane. BUM traffic uses ingress replication (the Type-3 flood list) or the VNI’s multicast group. Every L2VNI is assumed to exist on every leaf. A host is either learned by all leaves or by none (the “Destination learned” option). Type-5 prefix routes, external connectivity (border leaves), multi-site, vPC and multihoming (ESI), MAC mobility, and ACLs are not modelled. Command syntax follows NX-OS and may differ between releases and on other vendors."],
      links:[["RFC 7432 · BGP MPLS-based EVPN","https://datatracker.ietf.org/doc/html/rfc7432"],
        ["RFC 8365 · EVPN as a network virtualization overlay","https://datatracker.ietf.org/doc/html/rfc8365"],
        ["RFC 9135 · Integrated routing and bridging in EVPN","https://datatracker.ietf.org/doc/html/rfc9135"]],
    },
  });
})();
