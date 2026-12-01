"use strict";
// DMVPN technology pack: registers the Cisco IOS XE DMVPN model (mGRE, NHRP, IKEv2/IPsec, EIGRP) with the Packet Walk core.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof DmvpnConfig!=="undefined" ? DmvpnConfig : require("./config.js");
  const Lab = typeof DmvpnLab!=="undefined" ? DmvpnLab : require("./model.js");
  const Packs = typeof DmvpnPacks!=="undefined" ? DmvpnPacks : require("./packs.js");

  const spokes=(cfg)=>cfg.routers.filter((r)=>r.role==="spoke");
  Core.registerTech({
    id:"dmvpn",
    vendor:"Cisco",
    name:"DMVPN",
    title:"Cisco DMVPN",
    sample:Config.demo,
    validate:Config.validate,
    trace:Lab.trace,
    useCases:Packs,
    ui:{
      viewLabel:"CISCO DMVPN",
      tagline:"Follow a packet over DMVPN: the EIGRP route over Tunnel0, NHRP from tunnel address to NBMA address, GRE and ESP with every byte counted, the hub's redirect and the spoke-to-spoke shortcut, and where it breaks when NHRP or IKEv2 fails.",
      summary:(cfg)=>({title:cfg.name+" · "+cfg.routers.length+" routers · "+cfg.crypto.transform+" "+cfg.crypto.mode,
        cards:cfg.routers.map((r)=>({title:r.name+" · "+r.role,info:"Tunnel0 "+r.tunnel.ip+"/"+r.tunnel.mask+" · NBMA "+r.nbma.ip+" · "+cfg.lans.filter((l)=>l.router===r.id).map((l)=>l.prefix).join(", ")}))}),
      focusTargets:(cfg)=>cfg.routers.map(({id,name})=>[id,name]),
      endpoints:(cfg,index)=>cfg.endpoints.map((ep)=>[ep.id,ep.name+" · "+ep.ip+" ("+index.routers.get(index.lans.get(ep.lan).router).name+")"]),
      failable:{label:"Fault",choices:(cfg)=>{
        const s=spokes(cfg);
        return [...s.map((r)=>["nhrp:"+r.id,r.name+" not registered (NHRP authentication)"]),...s.map((r)=>["ike:"+r.id,"IKEv2 "+r.name+" ↔ hub fails (NO_PROPOSAL_CHOSEN)"]),
          ...s.flatMap((a,i)=>s.slice(i+1).map((b)=>["ike:"+a.id+"-"+b.id,"IKEv2 "+a.name+" ↔ "+b.name+" blocked (UDP 500/4500)"]))];
      }},
      options:[{key:"shortcut",label:"NHRP shortcut installed",default:false,title:"The resolution already ran: Phase 3 has an H route, Phase 2 an NHRP entry for the other spoke"},
        {key:"phase2",label:"Phase 2 design",default:false,title:"No summary, no next-hop-self, no split-horizon on the hub's Tunnel0; no redirect or shortcut"},
        {key:"phase2Summary",label:"Phase 2 with the hub summary",default:false,title:"Phase 2 knobs, but the hub still advertises the summary"}],
      traffic:[["unicast","IP unicast (1400 bytes, DF)"],["ping-df","Ping 1500 bytes, DF set"],["ping","Ping 1500 bytes, DF clear"]],
      noPorts:["ping-df","ping"],
      flowFacts:(run)=>[["Source",run.source.name+" · "+run.source.ip],["Destination",run.destination.name+" · "+run.destination.ip],["Design",run.design],["Shortcut",run.shortcut]],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample values with your own: host addresses, LAN prefixes and gateways, router names. IDs stay the same, so the traces keep working. Tunnel and NBMA addresses are in the JSON editor.",
      editorIntro:"Import a Packet Walk DMVPN JSON file or edit it below: transports, routers (one hub; role, nbma {interface, ip, vrf, transport}, tunnel {ip, mask, mtu, mss, key}, nhrp {networkId, nhs on the spokes, redirect on the hub, shortcut on the spokes}), "+
        "lans (router, interface, prefix, gateway), crypto (ikev2 proposal, prf, group; transform; mode transport or tunnel), routing (EIGRP as, summary, nextHopSelf, splitHorizon) and endpoints. Valid configurations are saved in this browser.",
      notes:["The pack models Cisco IOS XE 17.x routers on one DMVPN cloud: Tunnel0 with tunnel mode gre multipoint, tunnel source GigabitEthernet0/1 in front-door VRF INET, ip nhrp network-id 1, ip mtu 1400, ip tcp adjust-mss 1360 and tunnel protection ipsec profile DMVPN (IKEv2, AES-GCM-256, PRF SHA-384, group 19, pre-shared keys; ESP esp-gcm 256, transport mode). "+
        "The hub has ip nhrp map multicast dynamic and ip nhrp redirect; the spokes ip nhrp nhs 10.0.0.1 nbma 203.0.113.1 multicast and ip nhrp shortcut. EIGRP named mode runs over Tunnel0. The routing tables are derived from the hub's af-interface Tunnel0 knobs (summary-address, next-hop-self, split-horizon), so Phase 3 (the lab) and Phase 2 (an option) are the same routers with other knobs.",
        "Phase 3: the hub sends an NHRP redirect when a packet leaves Tunnel0, the NHRP network it came in on; the spoke resolves the destination host, the other spoke answers over its own new IKEv2/IPsec tunnel with its whole LAN prefix, and an H route (AD 250, more specific than the summary, or a next-hop override %) is installed. The shortcut option walks a packet after that exchange; the exchange itself is told in the step text, not animated. "+
        "Phase 2: the spoke resolves the next hop's tunnel address and forwards via the NHS until the reply arrives. Header sizes are arithmetic from the transform set, the mode and the tunnel key. SPIs, sequence numbers, the host's initial TTL, NHRP timers and EIGRP metrics are illustrative (≈). "+
        "Not modelled: dual hub or dual cloud, hierarchical DMVPN, spokes behind NAT (NAT-T), BGP or OSPF over DMVPN, IKEv1, certificates, per-tunnel QoS, multicast data, IPv6, more than one overlay VRF, fragmentation after encryption."],
      links:[["Dynamic Multipoint VPN configuration guide (IOS XE)","https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_conn_dmvpn/configuration/xe-16/sec-conn-dmvpn-xe-16-book.html"],
        ["FlexVPN and IKEv2 configuration guide (IOS XE)","https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_conn_ike2vpn/configuration/xe-16/sec-flex-vpn-xe-16-book.html"],
        ["NHRP configuration guide (IOS XE)","https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr_nhrp/configuration/xe-16/nhrp-xe-16-book.html"]],
    },
  });
})();
