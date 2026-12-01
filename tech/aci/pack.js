"use strict";
// Cisco ACI technology pack: registers the ACI model with the Packet Walk core.
// Everything the UI needs to know about ACI is here; core/app.js stays technology-neutral.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof TwinConfig!=="undefined" ? TwinConfig : require("./config.js");
  const Lab = typeof AciLab!=="undefined" ? AciLab : require("./model.js");
  const Packs = typeof TwinPacks!=="undefined" ? TwinPacks : require("./packs.js");
  const Topo = typeof AciTopology!=="undefined" ? AciTopology : require("./topology.js");

  Core.registerTech({
    id:"aci",
    vendor:"Cisco",
    name:"Cisco ACI",
    title:"Cisco ACI Fabric",
    sample:Config.demo,
    validate:Config.validate,
    trace:Lab.trace,
    useCases:Packs,
    // Configs saved before the Packet Walk rename are read once from this key.
    legacyStorageKey:"vexpertai.aci-twin.v1",
    ui:{
      viewLabel:"SINGLE-POD FABRIC",
      tagline:"Model your applications and follow a packet through the switches, endpoint groups, and contracts that decide its path.",
      summary:(cfg,index)=>({title:cfg.tenant+" · "+cfg.apps.length+(cfg.apps.length===1?" application":" applications"),
        cards:cfg.apps.map((app)=>({title:app.name,info:cfg.epgs.filter((e)=>e.app===app.id)
          .map((epg)=>epg.name+" · "+index.bds.get(epg.bd).name).join(" / ")||"No endpoint groups"}))}),
      focusTargets:(cfg)=>cfg.leaves.map(({id,name})=>[id,name]),
      // The Switches dialog: leaf fields, smart defaults, what points at a leaf, and the APIC import.
      topology:{
        leafFields:[{key:"tep",label:"TEP address",type:"ipv4"}],
        limits:Topo.limits, newLeaf:Topo.newLeaf, newSpine:Topo.newSpine,
        leafRefs:[{list:"endpoints",key:"leaf",label:"endpoint"},{list:"l3outs",key:"leaf",label:"L3Out"},
          {list:"firewalls",within:"interfaces",key:"leaf",label:"firewall interface"},{list:"adcs",key:"leaf",label:"load balancer"}],
        importers:[{id:"apic",label:"APIC: topSystem and fabricLink (JSON)",parse:Topo.parseApic,
          help:"On the APIC run moquery -c topSystem -o json, and optionally moquery -c fabricLink -o json, or open /api/class/topSystem.json and /api/class/fabricLink.json. "+
            "Paste the output here (both, one after the other). Controllers are ignored. Leaves become l<node ID> and spines s<node ID>, so nodes 101, 102, 201 and 202 keep the sample use cases.",
          placeholder:'{"totalCount":"3","imdata":[{"topSystem":{"attributes":{"id":"101","name":"leaf-101","role":"leaf","address":"10.0.72.64"}}}, …]}'}],
      },
      // Flow sources and destinations. "ext" is the core's outside-address endpoint (asks for an IP).
      endpoints:(cfg,index)=>{
        const list=cfg.endpoints.map((ep)=>[ep.id,ep.name+" · "+ep.ip+" ("+index.leaves.get(ep.leaf).name+")"]);
        const vips=(cfg.virtualServers??[]).map((v)=>["vs:"+v.id,"VIP "+v.vip+":"+v.port+" · "+v.name+" ("+(index.adcs?.get(v.adc)?.name??v.adc)+")"]);
        return [...list,...vips,...(cfg.l3outs?.length?[["ext","Outside the fabric (via L3Out)…"]]:[])];
      },
      traffic:[["unicast","IP unicast"],["arp","ARP request"]],
      noPorts:["arp"],
      failable:{label:"Unavailable spine",choices:(cfg)=>cfg.spines.map(({id,name})=>[id,name])},
      options:[{key:"learned",label:"Destination learned on ingress leaf",default:true,
        title:"When off, the ingress leaf has not learned the remote destination yet: the packet goes through the spine proxy and the egress leaf applies policy."},
        {key:"memberDown",label:"A pool member is down (load balancer)",default:false,
          title:"The health monitor marks the member the rotation would pick as down: the BIG-IP picks the next one."},
        {key:"reply",label:"Reply in an existing session (firewall)",default:false,
          title:"Treat this packet as the reply of a connection in the other direction. A stateful firewall lets it through only if that connection was permitted; without a session a TCP reply is dropped."}],
      checkFlow:(flow)=>flow.traffic==="arp"&&(flow.source==="ext"||flow.destination==="ext")?
        "ARP stays inside one subnet. Choose IP unicast for traffic through an L3Out.":"",
      // Context the headers do not carry (addresses and ports are in the packet x-ray).
      flowFacts:(run)=>[["Source",run.source.name+" · EPG "+run.source.epg.name],["Destination",run.destination.name+" · EPG "+run.destination.epg.name],
        ["VRF",(run.source.vrf??run.destination.vrf)?.name??"—"],...(run.traffic==="arp"?[["Packet","ARP request · who has "+run.arpTarget+"?"]]:[])],
      // Choices for mapping-form fields of type "ref".
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name]),
      mapperIntro:"Replace the sample values with your own: names, addresses, VLANs, VNIDs, pcTags and contract ports. "+
        "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working.",
      editorIntro:"Import a twin JSON file or edit it below. You can change applications, EPGs, BDs, VRFs, endpoints, contracts, switches, TEPs, and fabric links. Valid configurations are saved in this browser.",
      notes:["The twin models known IPv4 endpoints, tagged static attachments, directional TCP or UDP destination-port permits, and intra-EPG isolation. It supports same-leaf and cross-leaf forwarding within a VRF. Each trace is a simulation from the supplied configuration. The JSON format is specific to this twin. The blocks inside each chassis represent logical lookup and policy decisions using APIC constructs. The order is a teaching sequence, and exact hardware stages vary by platform and traffic type. The alternate-spine trace starts with one fabric path unavailable and represents the state after convergence. When the destination is not learned on the ingress leaf, the egress leaf applies policy. L2 traffic goes to the spine proxy, or is flooded through the BD's multicast group (GIPo) when the BD is set to flood unknown unicast. ARP requests follow the BD's ARP flooding setting and are allowed by the implicit ARP rule rather than by contracts. The twin assumes every endpoint is known to the spine COOP database, so spine glean is not shown. IP multicast (IGMP snooping, PIM) is not modeled. L3Out traffic is classified by longest prefix against the VRF's external EPG subnets. 0.0.0.0/0 uses the reserved pcTag 15 as a destination and the VRF pcTag as a source. Policy follows the default ingress enforcement direction, so it runs on the leaf with the endpoint. Contracts are evaluated per pcTag pair: forward on the destination port, the return rule on the source port when reverse filter ports are on, vzAny, the preferred group, and the implicit deny. Stateful filters, TCP flags, taboo contracts and contract priorities are not modeled. Proxy ARP for isolated EPGs is not modeled. Shared L3Outs, transit routing, and BD subnet advertisement are not modeled. The internal VLAN IDs a leaf uses are switch-local and are described but not shown. The command shown on the diagram for each step is what to run on that switch (or the APIC) to see the same state in a real fabric. Commands marked “syntax varies” differ between NX-OS releases. The packet x-ray under the diagram shows the headers at each step. Routed across the fabric, both inner MACs are fabric-internal router MACs that the egress leaf ignores (it routes on the inner IP in the VRF named by the VNID). Inbound L3Out traffic is shown going straight to the compute leaf’s TEP, which assumes the border leaf has learned the endpoint; with “Disable Remote EP Learning”, which Cisco recommends with ingress enforcement, the border leaf sends it to the spine proxy instead (trace it as a first packet to see that). For a flood, one copy is shown; every leaf with the BD receives one.",
        "Service leaf. Leaf 103 is the sample’s border and service leaf: the L3Out and both firewalls attach there, as on a production border/service leaf pair (vPC pairs are not modelled; a leaf’s role is the optional field role:\"service\"). The twin assumes inbound traffic enters on the L3Out whose external EPG classifies its source (in a real fabric, outside routing decides where it enters; classification is VRF-wide). "+
        "Load balancer. BIG-IP-01 is attached one-arm to the service leaf by an EPG static path (physical domain and VLAN pool not shown); the VIPs and the self IP are learned there with its MAC. Member choice is round robin from the client's source port (deterministic for teaching; a real BIG-IP takes the next member per new connection, each TMM keeping its own rotation), the monitor state is a trace option, and SNAT automap uses the non-floating self IP of a standalone unit; in an HA pair automap uses the floating self IP of the egress VLAN, which is what you see in production (monitors always use the non-floating self IP, so the contract toward the members must allow the probes too). The source port is kept when possible (source-port preserve, the default). The twin draws one translated packet, the way a FastL4 virtual server forwards it; a Standard virtual server is a full proxy that completes the client's handshake and opens its own server-side connection. The virtual server type is not modelled. Without SNAT (unless the BIG-IP is the servers' gateway) the server answers the client directly through its ACI gateway: the reply never reaches the BIG-IP, and the client normally resets it. The service leaf is also the border leaf here: the traces assume it has learned the remote endpoints; with Disable Remote EP Learning (recommended with ingress enforcement) the second leg goes to the spine proxy and policy runs on the member's leaf (trace it as a first packet). Service graphs, PBR, two-arm and iRules are not modelled. "+
        "Firewalls. Two production designs are modelled. Network-centric: BDs with unicast routing off only bridge, ACI learns MACs only, ARP flooding is on, and a firewall (FW-Int) holds each subnet’s gateway on a trunk with one sub-interface per zone; the zones’ VRF is unenforced, so ACI permits everything and the firewall is the policy. Traffic between zones crosses the fabric twice (to the firewall leaf and back), each leg bridged with its own BD VNID and pcTag; the same firewall MAC is learned once per BD. The EPGs reach the firewall port through a physical domain with the VLAN pool and a static path per EPG (not shown). Perimeter: the L3Out peer is FW-Edge’s inside interface; outbound, the ACI contract runs on the compute leaf and the firewall rule on the firewall, and the firewall translates the source to its outside address (interface PAT); inbound, only the partner range is reachable (routed, no NAT). "+
        "The firewall is stateful and vendor-neutral: session lookup, route lookup, rules first match by sequence, implicit interzone deny, session created, then the L2 rewrite. A reply passes only on a session created by a permitted connection in the other direction; without one a TCP packet that is not a SYN is dropped. UDP replies use a pseudo-session until an idle timeout; ICMP echo-reply is stateful on most firewalls (on ASA with inspect icmp). ASA/FTD do not decrement the TTL by default, PAN-OS and FortiGate do. PAN-OS security rules match pre-NAT addresses and the post-NAT (destination) zone, while its NAT rules match the original packet with the zone from a route lookup on the original destination; ASA 8.3 and later match real addresses. The implicit deny is PAN-OS’s interzone default; on an ASA with no interface ACL, higher-to-lower security traffic is permitted, and two interfaces of equal security (FW-Int’s in-a and in-b) also need same-security-traffic permit inter-interface. With PAT, ASA keeps the real source port when it is free and PAN-OS DIPP picks a new one: the translated port shown is illustrative. FW-Edge’s inside and outside are shown with one MAC, as sub-interfaces of one port; separate physical interfaces each have their own. "+
        "Not modelled: ARP for the firewall gateway, traffic between zones and routed BDs or the outside (VRF sandwich), static or destination NAT, HA pairs and virtual MACs, service graphs and PBR, and IPS or application rules. Firewall commands use ASA/FTD syntax with the PAN-OS equivalent."],
      links:[["Cisco ACI Contract Guide", "https://www.cisco.com/c/en/us/products/collateral/networking/cloud-networking/application-centric-infrastructure/contract-guide.html"], ["Cisco ACI forwarding", "https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/6x/aci-fundamentals/cisco-aci-fundamentals-62x/fundamentals-62x.html"]],
    },
  });
})();
