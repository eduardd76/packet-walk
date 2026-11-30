"use strict";
// Cisco SD-WAN technology pack: registers the SD-WAN model with the Packet Walk core.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof SdwanConfig!=="undefined" ? SdwanConfig : require("./config.js");
  const Lab = typeof SdwanLab!=="undefined" ? SdwanLab : require("./model.js");
  const Packs = typeof SdwanPacks!=="undefined" ? SdwanPacks : require("./packs.js");

  Core.registerTech({
    id:"sdwan",
    name:"Cisco SD-WAN",
    title:"Cisco SD-WAN Overlay",
    sample:Config.demo,
    validate:Config.validate,
    trace:Lab.trace,
    useCases:Packs,
    ui:{
      viewLabel:"SD-WAN OVERLAY",
      tagline:"Follow a packet from a branch to the data center: service VPNs, OMP routes that point at TLOCs, the data policy, and the IPsec tunnel each edge picks.",
      summary:(cfg)=>({title:cfg.overlay+" · "+cfg.edges.length+(cfg.edges.length===1?" site":" sites"),
        cards:cfg.vpns.map((vpn)=>({title:"VPN "+vpn.vpn+" · "+vpn.name,
          info:cfg.lans.filter((l)=>l.vpn===vpn.id).map((l)=>(cfg.edges.find((e)=>e.id===l.edge)?.name??l.edge)+" "+l.prefix).join(" / ")||"No LANs"}))}),
      focusTargets:(cfg)=>cfg.edges.map(({id,name})=>[id,name]),
      endpoints:(cfg,index)=>cfg.endpoints.map((ep)=>{
        const lan=index.lans.get(ep.lan);
        return [ep.id,ep.name+" · "+ep.ip+" ("+index.edges.get(lan.edge).name+", VPN "+index.vpns.get(lan.vpn).vpn+")"];
      }),
      // A transport (every TLOC of that color is down) or a whole edge.
      failable:{label:"Unavailable transport or edge",choices:(cfg)=>[...cfg.transports.map(({id,name,color})=>[id,name+" ("+color+")"]),
        ...cfg.edges.map(({id,name})=>[id,name+" (edge)"])]},
      flowFacts:(run)=>[["Source",run.source.ip+" · VPN "+run.vpn],["Destination",run.destination.ip],
        ["Protocol",run.protocol+(run.protocol==="ICMP"?"":" "+run.srcPort+" → "+run.dstPort)]],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample values with your own: host addresses, service-side prefixes, VPN numbers, system IPs and TLOC addresses. "+
        "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working.",
      editorIntro:"Import a Packet Walk SD-WAN JSON file or edit it below: edges (system IP, site ID), transports (color, restrict), tlocs (one per edge and transport, with the WAN address and preference), "+
        "VPNs, service LANs and hosts, and the centralized dataPolicy (sites, vpns, sequences that match lans, protocol and port). Valid configurations are saved in this browser.",
      notes:["The SD-WAN pack models a Cisco Catalyst SD-WAN overlay with IOS XE WAN Edges. A service-side interface puts the packet in its service VPN (a VRF). "+
        "The VPN table holds connected routes for local LANs and OMP routes for remote ones; an OMP route's next hops are the remote edge's TLOCs (system IP, color, ipsec). "+
        "vSmart reflects OMP routes and pushes policy, but never forwards data: it is drawn with control links only. "+
        "A tunnel exists between two TLOCs of the same color, or of different colors when neither is restrict; the remote TLOC with the highest preference wins, and with equal preference a real edge load-shares flows (ECMP) while the twin shows the first in transport order. "+
        "The packet is encrypted with IPsec (ESP) between the TLOC addresses, and the VPN label tells the remote edge which VPN to use. The label value shown is illustrative: each edge allocates its own.",
        "One centralized data policy is modelled, applied from-service to a site list and a VPN list, with sequences matched in order (source and destination LAN, protocol, destination port) and accept or drop. "+
        "The twin applies it only to traffic that enters the overlay: traffic between two LANs of the same edge is routed locally without a policy step. "+
        "Not modelled: Application-Aware Routing and SLA classes, control policy (hub-and-spoke, route and TLOC filtering, route leaking between VPNs), Direct Internet Access and NAT, service chaining, localized policy and ACLs, QoS, multicast, TLOC extension, multi-region fabric, NAT traversal between TLOCs, and IPv6. "+
        "A transport that is down is modelled as every TLOC of that color being down. Commands follow IOS XE SD-WAN (show sdwan …) and may differ between releases."],
      links:[["Cisco Catalyst SD-WAN design guide","https://www.cisco.com/c/en/us/td/docs/solutions/CVD/SDWAN/cisco-sdwan-design-guide.html"],
        ["Cisco Catalyst SD-WAN routing configuration guide (OMP)","https://www.cisco.com/c/en/us/td/docs/routers/sdwan/configuration/routing/ios-xe-17/routing-book-xe.html"],
        ["Cisco Catalyst SD-WAN policies configuration guide","https://www.cisco.com/c/en/us/td/docs/routers/sdwan/configuration/policies/ios-xe-17/policies-book-xe.html"]],
    },
  });
})();
