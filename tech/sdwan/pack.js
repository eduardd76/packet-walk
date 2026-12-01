"use strict";
// Cisco SD-WAN technology pack: registers the SD-WAN model with the Packet Walk core.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof SdwanConfig!=="undefined" ? SdwanConfig : require("./config.js");
  const Lab = typeof SdwanLab!=="undefined" ? SdwanLab : require("./model.js");
  const Packs = typeof SdwanPacks!=="undefined" ? SdwanPacks : require("./packs.js");

  Core.registerTech({
    id:"sdwan",
    vendor:"Cisco",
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
      endpoints:(cfg,index)=>[...cfg.endpoints.map((ep)=>{
        const lan=index.lans.get(ep.lan);
        return [ep.id,ep.name+" · "+ep.ip+" ("+index.edges.get(lan.edge).name+", VPN "+index.vpns.get(lan.vpn).vpn+")"];
      }),...(cfg.neighbors?.length?[["ext","Behind a BGP neighbor (service side)…"]]:[])],
      // A transport (every TLOC of that color is down) or a whole edge.
      failable:{label:"Unavailable transport or edge",choices:(cfg)=>[...cfg.transports.map(({id,name,color})=>[id,name+" ("+color+")"]),
        ...cfg.edges.map(({id,name})=>[id,name+" (edge)"])]},
      // Context the headers do not carry (addresses and ports are in the packet x-ray).
      flowFacts:(run)=>[["Source",run.source.name+" · VPN "+run.vpn],["Destination",run.host]],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample values with your own: host addresses, service-side prefixes, VPN numbers, system IPs and TLOC addresses. "+
        "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working.",
      editorIntro:"Import a Packet Walk SD-WAN JSON file or edit it below: edges (system IP, site ID), transports (color, restrict), tlocs (one per edge and transport, with the WAN address and preference), "+
        "VPNs, service LANs and hosts, optional service-side BGP neighbors (edge, VPN, sub-interface and VLAN, addresses, the routes they advertise, redistributed into OMP), "+
        "and the centralized dataPolicy (sites, vpns, sequences that match lans, protocol and port). Valid configurations are saved in this browser.",
      notes:["The SD-WAN pack models a Cisco Catalyst SD-WAN overlay with IOS XE WAN Edges. A service-side interface puts the packet in its service VPN (a VRF; VPN 0 is the transport VPN, the global table, and VPN 512 the Mgmt-intf VRF). "+
        "The VPN table holds connected routes for local LANs and OMP routes for remote ones (administrative distance 251, so a static, OSPF or BGP route on the edge would win). An OMP route's next hops are the remote edge's TLOCs (system IP, color, ipsec); only the best paths are installed. "+
        "vSmart (now the SD-WAN Controller) reflects OMP routes, distributes the IPsec keys (no IKE between edges by default) and pushes policy, but never forwards data: it is drawn with control links only. "+
        "A tunnel exists between two TLOCs of the same color, or of different colors when neither is restrict, assuming the underlays can reach each other. The remote TLOC with the highest preference wins; with equal preference a real edge load-shares flows (ECMP), capped by vSmart's send-path-limit (4 by default) and the edge's ecmp-limit, while the twin shows the first in transport order. "+
        "OMP best-path selection also compares route preference before TLOC preference; the twin uses only TLOC preference. "+
        "The packet is encrypted with IPsec (ESP) over UDP (base port 12346) between the TLOC addresses, and the label the remote edge advertised with the route tells it which VPN to use. Inside ESP the label is an MPLS-style shim in front of the original packet (ESP carries MPLS-in-IP), so it is encrypted too; only the SPI and sequence number are in clear. The label values shown are illustrative: each edge allocates its own. Both UDP ports start at the base port; a port offset, port hopping or NAT (learned through vBond/STUN) can change them, and this is not NAT-T port 4500. "+
        "Private colors (mpls, private1–6) use the interface address; public colors (biz-internet and others) use the NAT public address: NAT is not modelled. "+
        "An edge failure is detected in the data plane: BFD (hello 1 s × multiplier 7 by default) marks its paths unusable after about 7 s, while OMP graceful restart (12 hours by default) may keep the routes listed as stale.",
        "One centralized data policy is modelled, applied from-service to a list of edges (a real site-list holds site IDs, so every edge of a site gets it) and a VPN list. It runs on ingress, before the route lookup, for every packet from the LAN. On IOS XE it is an ingress feature on service-side interfaces, so the twin also applies it to traffic routed between two LANs of the same edge: verify this on your release. "+
        "Sequences are matched in order (source and destination LAN, protocol, destination port), with accept or drop and an optional count; an unset default-action is drop. The policy is stateless and per direction. "+
        "Not modelled: the from-tunnel and all directions, set actions (set tloc or tloc-list, set vpn, local-tloc, next-hop, NAT, service chaining, log, cflowd), other match fields (source port, DSCP, packet length, applications, TCP flags), Application-Aware Routing and SLA classes, control policy (hub-and-spoke, route and TLOC filtering, route leaking between VPNs), Direct Internet Access, localized policy and ACLs, SGT tagging, QoS, multicast, TLOC extension, multi-region fabric, and IPv6. "+
        "A transport that is down is modelled as every TLOC of that color being down. Commands follow IOS XE SD-WAN 17.x (show sdwan …); policy names may appear with a vManage prefix, and output may differ between releases."],
      links:[["Cisco Catalyst SD-WAN design guide","https://www.cisco.com/c/en/us/td/docs/solutions/CVD/SDWAN/cisco-sdwan-design-guide.html"],
        ["Cisco Catalyst SD-WAN routing configuration guide (OMP)","https://www.cisco.com/c/en/us/td/docs/routers/sdwan/configuration/routing/ios-xe-17/routing-book-xe.html"],
        ["Cisco Catalyst SD-WAN policies configuration guide","https://www.cisco.com/c/en/us/td/docs/routers/sdwan/configuration/policies/ios-xe-17/policies-book-xe.html"]],
    },
  });
})();
