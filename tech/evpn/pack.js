"use strict";
// VXLAN BGP EVPN technology pack: registers the EVPN model with the Packet Walk core.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof EvpnConfig!=="undefined" ? EvpnConfig : require("./config.js");
  const Lab = typeof EvpnLab!=="undefined" ? EvpnLab : require("./model.js");
  const Packs = typeof EvpnPacks!=="undefined" ? EvpnPacks : require("./packs.js");
  const Topo = typeof EvpnTopology!=="undefined" ? EvpnTopology : require("./topology.js");
  const EOS_NOTES=["In Arista EOS mode the same model is shown with EOS words and commands: access ports in one VLAN per L2VNI (vxlan vlan … vni … on interface Vxlan1), a distributed anycast gateway on every leaf (ip address virtual on each SVI, with one ip virtual-router mac-address), symmetric IRB with one L3VNI per VRF (vxlan vrf … vni …), and BGP EVPN route types 2 (MAC/IP), 3 (IMET), and 5 (IP prefix). Spines route the underlay and never look inside VXLAN. Remote hosts are learned only from BGP EVPN routes, never from the data plane. BUM traffic uses ingress replication (the flood list built from Type-3 routes) or the VNI’s multicast group. Every L2VNI is assumed to exist on every leaf. A host is either learned by all leaves or by none (the “Destination learned” option). The border leaf uses a VRF-lite handoff: a routed sub-interface and eBGP per VRF; it re-advertises the prefixes it learns as Type-5 IP prefix routes, and advertises the fabric subnets to the router. Spines are iBGP route reflectors here; most Arista designs use eBGP with the spines as plain eBGP peers, which changes the control plane, not the packet. Not modelled: Type-5 routes for fabric subnets, multi-site, EVPN all-active multihoming with ESI, MAC mobility, the VXLAN Group Policy Option, ACLs, and CloudVision. EOS answers ARP from entries learned through EVPN (show arp lists them on the VLAN with Vxlan1); the twin’s per-VNI ARP suppression switch stands for that, and EOS has no per-VNI knob. Host ports use EOS names (Ethernet5, Port-Channel10) in this mode; the lab file keeps whatever names you typed. Routes from EVPN show as B I here (iBGP); in eBGP designs they are B E. Command output wording varies between EOS releases; commands marked ≈ are from memory.",
    "MLAG with VXLAN: both peers use the same address on Loopback1, the Vxlan1 source interface (the shared, or logical, VTEP); each keeps its own Loopback0 for BGP. Every EVPN route from the pair carries the shared VTEP as next hop, for dual-attached and single-attached hosts alike, and a peer encapsulates with it as outer source. Both peers advertise it into the underlay, so the spines ECMP-hash traffic to either one; the twin shows the first peer that is up (and, for a dual-attached source, the link to that peer). Arista MLAG VTEPs configure vxlan virtual-router encapsulation mac-address mlag-system-id, so both peers advertise one shared router MAC and a routed packet that lands on either peer is routed; the twin keeps each peer’s own router MAC (and assumes the receiving peer’s route is the best path), which changes the inner destination MAC shown, not the path. A packet that lands on the peer without the host’s port crosses the MLAG peer-link: MLAG synchronizes MAC tables, and the twin assumes ARP entries are synchronized. With one peer down, the survivor still advertises the shared VTEP and delivers on its port-channel links; a single-attached host on the failed peer is unreachable. Edit pairs in the JSON editor (vpcPairs), and pick a peer under Unavailable switch. Not modelled: BUM handling on MLAG (which peer floods to MLAG interfaces), the peer-link heartbeat and split-brain (dual-primary), the real port-channel and ECMP hashes, and a border leaf on an MLAG pair."];

  // Vendor dialects: the same model, config and use cases; the words, commands and importer change.
  const eos=(d)=>d==="eos";
  const make=(dialect)=>({
    id:"evpn",
    dialect,
    dialects:[["nxos","Cisco NX-OS","Cisco"],["eos","Arista EOS","Arista"]],
    name:"VXLAN EVPN",
    title:"VXLAN EVPN Fabric",
    sample:Config.demo,
    validate:Config.validate,
    trace:(cfg,index,flow)=>Lab.trace(cfg,index,{...flow,dialect}),
    useCases:Packs.forDialect(dialect),
    ui:{
      viewLabel:"VXLAN EVPN FABRIC",
      tagline:"Follow a packet through VTEPs, VNIs, and the BGP EVPN routes that tell each leaf where every host is.",
      summary:(cfg,index)=>({title:cfg.fabric+" · "+cfg.vnis.length+(cfg.vnis.length===1?" VNI":" VNIs"),
        cards:cfg.vrfs.map((vrf)=>({title:vrf.name+" · L3VNI "+vrf.l3vni,
          info:cfg.vnis.filter((v)=>v.vrf===vrf.id).map((v)=>v.name+" · VLAN "+v.vlan+" · VNI "+v.vni).join(" / ")||"No L2VNIs"}))}),
      focusTargets:(cfg)=>cfg.leaves.map(({id,name})=>[id,name]),
      // The Switches dialog: leaf fields, smart defaults, what points at a leaf, and the show nve peers import.
      topology:{
        leafFields:[{key:"vtep",label:eos(dialect)?"VTEP (Loopback1; MLAG peer: own Loopback0)":"VTEP (NVE source)",type:"ipv4"},{key:"rmac",label:"Router MAC",type:"mac"}],
        limits:Topo.limits, newLeaf:Topo.newLeaf, newSpine:Topo.newSpine,
        leafRefs:[{list:"endpoints",key:"leaf",label:"host"},{list:"externals",key:"leaf",label:"border connection"}],
        importers:eos(dialect)?[{id:"vxlan-vtep",label:"EOS: show vxlan vtep",parse:Topo.parseVxlanVtep,
          help:"Run show vxlan vtep on one or more leaves and paste the output. Every remote VTEP that is not a leaf yet is added and linked to every spine; the output has no router MACs, so new leaves get the next one in the lab’s pattern. Existing leaves, spines and hosts stay.",
          placeholder:"Remote VTEPS for Vxlan1:\n\nVTEP           Learned Via         MAC Address Learning       Tunnel Type(s)\n-------------- ------------------- -------------------------- --------------\n10.0.0.3       control plane       control plane              unicast, flood"}]:
          [{id:"nve",label:"NX-OS: show nve peers",parse:Topo.parseNvePeers,
          help:"Run show nve peers on one or more leaves and paste the output. Every peer VTEP that is not a leaf yet is added with its router MAC and linked to every spine. Existing leaves, spines and hosts stay.",
          placeholder:"Interface Peer-IP          State LearnType Uptime   Router-Mac\nnve1      10.0.0.3         Up    CP        01:15:09 5254.0003.0003"}],
      },
      endpoints:(cfg,index)=>{
        const list=cfg.endpoints.map((ep)=>[ep.id,ep.name+" · "+ep.ip+" ("+(ep.vpc?index.vpcOf.get(ep.leaf).name+(eos(dialect)?" MLAG":" vPC"):index.leaves.get(ep.leaf).name)+")"]);
        return cfg.externals?.length?[...list,["ext","Outside the fabric (via border leaf)…"]]:list;
      },
      checkFlow:(flow)=>flow.traffic==="arp"&&(flow.source==="ext"||flow.destination==="ext")?
        "ARP stays inside one subnet. Choose IP unicast for traffic through the border leaf.":"",
      traffic:[["unicast","IP unicast"],["arp","ARP request"]],
      noPorts:["arp"],
      // A spine, or a vPC member leaf (the trace then reaches the pair's VIP through the surviving member).
      failable:{label:"Unavailable switch",choices:(cfg)=>[...cfg.spines.map(({id,name})=>[id,name]),
        ...(cfg.vpcPairs??[]).flatMap((p)=>p.leaves.map((id)=>[id,(cfg.leaves.find((l)=>l.id===id)?.name??id)+(eos(dialect)?" (MLAG peer)":" (vPC member)")]))]},
      options:[{key:"learned",label:"Destination learned (EVPN route received)",default:true,
        title:"When off, no leaf has advertised the destination yet: bridged traffic is flooded as unknown unicast, and routed traffic triggers a glean ARP."}],
      // Context the headers do not carry (addresses and ports are in the packet x-ray).
      flowFacts:(run)=>[...[["Source",run.source],["Destination",run.destination]].map(([k,e])=>[k,e.name+(e.id==="ext"?" · outside":" · VNI "+e.vni.vni)]),
        ...(run.traffic==="arp"?[["Packet","ARP request · who has "+run.arpTarget+"?"]]:[])],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name]),
      mapperIntro:"Replace the sample values with your own: host names, addresses, VLANs, VNIs, VTEP addresses and router MACs. "+
        "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working.",
      editorIntro:eos(dialect)?"Import a Packet Walk EVPN JSON file or edit it below: leaves (VTEP and router MAC), spines, links, VRFs with their L3VNI, L2VNIs, and hosts. An MLAG pair is an entry in vpcPairs ({id, name, domain, leaves: [two leaf IDs], vip: the shared VTEP on Loopback1, peerLink}); a dual-attached host has vpc: true and the leaf of either peer. The same file works with either vendor. Valid configurations are saved in this browser.":"Import a Packet Walk EVPN JSON file or edit it below: leaves (VTEP and router MAC), spines, links, VRFs with their L3VNI, L2VNIs, and hosts. A vPC pair is an entry in vpcPairs ({id, name, domain, leaves: [two leaf IDs], vip, peerLink}); a dual-attached host has vpc: true and the leaf of either member. Valid configurations are saved in this browser.",
      notes:eos(dialect)?EOS_NOTES:["The EVPN pack models an NX-OS-style VXLAN BGP EVPN fabric: access ports in one VLAN per L2VNI, a distributed anycast gateway on every leaf, symmetric IRB with one L3VNI per VRF, and BGP EVPN route types 2 (MAC/IP), 3 (inclusive multicast), and 5 (IP prefix). Spines route the underlay and never look inside VXLAN. Remote hosts are learned only from BGP EVPN routes, never from the data plane. BUM traffic uses ingress replication (the Type-3 flood list) or the VNI’s multicast group. Each VRF’s L3VNI has its own VLAN and SVI (VLAN 2500 in the sample). Every L2VNI is assumed to exist on every leaf. A host is either learned by all leaves or by none (the “Destination learned” option). ARP suppression on Nexus 9000 may need TCAM carving (the arp-ether region). The border leaf uses a VRF-lite handoff: a routed sub-interface and eBGP per VRF; it re-advertises the prefixes it learns as Type-5 IP prefix routes, and advertises the fabric subnets to the router. Spines are iBGP route reflectors here; in eBGP designs they are plain eBGP peers. Traffic through the border leaf assumes the host is learned. Not modelled: Type-5 routes for fabric subnets, multi-site, multihoming with ESI, MAC mobility, the VXLAN Group Policy Option, and ACLs. Command syntax follows NX-OS and may differ between releases and on other vendors.",
        "vPC with an anycast VTEP models the NX-OS default, without advertise-pip. Each member keeps its own VTEP address (the PIP), and both share a secondary IP on the NVE source loopback, the VIP. Every EVPN route from the pair carries the VIP as next hop, for dual-attached and orphan hosts alike, and a member encapsulates with the VIP as outer source. Both members advertise the VIP into the underlay, so the spines ECMP-hash traffic to either one; the twin shows the first member that is up (and, for a dual-attached source, the link to that member). Each member’s route carries its own router MAC; the twin assumes the receiving member’s route is the best path. A packet that lands on the member without the host’s port crosses the vPC peer-link: vPC synchronizes MAC tables, and the twin assumes ip arp synchronize and peer-gateway. With one member down, the survivor still advertises the VIP and delivers on its port-channel links; an orphan host on the failed member is unreachable. Edit pairs in the JSON editor (vpcPairs), and pick a member under Unavailable switch. Not modelled: advertise-pip and advertise virtual-rmac (Type-5 routes with each member’s PIP and router MAC, Type-2 routes with a virtual router MAC), BUM on vPC (the multicast designated forwarder, which member floods to vPC ports, peer-link filtering; flooded traffic in the twin simply lands on the first member), peer-keepalive and split-brain, the real port-channel and ECMP hashes, and a border leaf on a vPC pair."],
      links:[...(eos(dialect)?[["Arista EOS user manual","https://www.arista.com/en/um-eos"]]:[]),["RFC 7432 · BGP MPLS-based EVPN","https://datatracker.ietf.org/doc/html/rfc7432"],
        ["RFC 8365 · EVPN as a network virtualization overlay","https://datatracker.ietf.org/doc/html/rfc8365"],
        ["RFC 9135 · Integrated routing and bridging in EVPN","https://datatracker.ietf.org/doc/html/rfc9135"],
        ["RFC 9136 · IP prefix advertisement in EVPN (Type-5)","https://datatracker.ietf.org/doc/html/rfc9136"]],
    },
  });
  const variants={nxos:make("nxos"),eos:make("eos")};
  Core.registerTech({...variants.nxos,forDialect:(d)=>variants[d]??variants.nxos});
})();
