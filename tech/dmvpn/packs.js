"use strict";
// DMVPN use cases: presets, verify commands, and the mapping-form schema.
const DmvpnPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");

  const schema = {
    endpoints:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"}],
    lans:[{key:"prefix",label:"LAN prefix",type:"text"},{key:"gateway",label:"Gateway",type:"text"},{key:"interface",label:"LAN interface",type:"text"}],
    routers:[{key:"name",label:"Router name",type:"text"}]
  };
  const typeLabels = {endpoints:"Host",lans:"LAN",routers:"Router"};
  const pc1pc2={source:"pc1",destination:"pc2",protocol:"TCP",dstPort:443};

  const packs = [
    {id:"hub-spoke",group:"Hub and spoke",title:"Hub and spoke: NHS mapping and registration",
      summary:"PC-1 reaches Server-1 behind the hub: the EIGRP route points at the hub's tunnel address, the static NHS mapping gives its NBMA address, and GRE and ESP wrap the packet. The reply uses the hub's dynamic NHRP entry, created when Spoke-1 registered.",
      presets:[
        {id:"to-dc",label:"PC-1 → Server-1",flow:{source:"pc1",destination:"server1",protocol:"TCP",dstPort:443}},
        {id:"from-dc",label:"Server-1 → PC-1 (reply)",flow:{source:"server1",destination:"pc1",protocol:"TCP",srcPort:443,dstPort:51000}}],
      verify:["show dmvpn  ({routers.hub1.name}: one peer per spoke, attribute D (dynamic), state UP)",
        "show ip nhrp nhs detail  ({routers.spoke1.name}: the NHS with flag RE, registration answered)",
        "show ip eigrp neighbors  ({routers.hub1.name}: one neighbor per spoke on Tunnel0; {routers.spoke1.name}: the hub)",
        "show ip route {endpoints.server1.ip}  ({routers.spoke1.name}: {lans.dc.prefix} via the hub's tunnel address, Tunnel0)",
        "show crypto ikev2 sa  (one SA per peer, status READY)",
        "show crypto ipsec sa  (#pkts encaps and decaps growing on the SA with each peer)"]},
    {id:"phase3",group:"Phase 3",title:"Phase 3: redirect, resolution, shortcut",
      summary:"The spokes only know the hub's summary, so the first packet from PC-1 to PC-2 goes through Hub-1, which forwards it and sends Spoke-1 an NHRP redirect. Spoke-1 resolves PC-2's address, Spoke-2 answers with its whole LAN prefix, and an H route sends the next packets straight to Spoke-2.",
      presets:[
        {id:"first",label:"PC-1 → PC-2, first packet",flow:{...pc1pc2}},
        {id:"shortcut",label:"PC-1 → PC-2, shortcut",flow:{...pc1pc2,shortcut:true}}],
      verify:["show ip nhrp traffic interface Tunnel0  ({routers.hub1.name}: Redirect sent; {routers.spoke1.name}: Resolution Request sent, Resolution Reply received)",
        "show ip route nhrp  ({routers.spoke1.name}: H {lans.lan2.prefix} [250/1] via Spoke-2's tunnel address, Tunnel0)",
        "show ip route {endpoints.pc2.ip}  ({routers.spoke1.name}: the H route, more specific than the summary)",
        "show dmvpn detail  ({routers.spoke1.name}: Spoke-2 with attribute D, and {lans.lan2.prefix} with DT2)",
        "show ip cef {endpoints.pc2.ip}  ({routers.spoke1.name}: next hop Spoke-2's tunnel address, Tunnel0)"]},
    {id:"phase2",group:"Phase 2",title:"Phase 2: the routing protocol keeps the spoke as next hop",
      summary:"Phase 2 needs every spoke route with its own next hop: no summary, no next-hop-self and no split-horizon on the hub's Tunnel0. The first packet goes via the hub while Spoke-1 resolves 10.0.0.12; once resolved it goes direct. Keep the summary and the next hop is always the hub: never spoke to spoke.",
      presets:[
        {id:"first",label:"PC-1 → PC-2, first packet",flow:{...pc1pc2,phase2:true}},
        {id:"resolved",label:"PC-1 → PC-2, resolved",flow:{...pc1pc2,phase2:true,shortcut:true}},
        {id:"summary",label:"PC-1 → PC-2, summary kept",flow:{...pc1pc2,phase2Summary:true,shortcut:true}}],
      verify:["show ip route {endpoints.pc2.ip}  ({routers.spoke1.name}: {lans.lan2.prefix} via Spoke-2's tunnel address in Phase 2; the summary via the hub when it is kept)",
        "show ip eigrp topology {lans.lan2.prefix}  ({routers.spoke1.name}: the next hop the hub advertised)",
        "show ip nhrp  ({routers.spoke1.name}: the entry for Spoke-2's tunnel address once resolved)",
        "show running-config | section router eigrp  ({routers.hub1.name}: af-interface Tunnel0 with no next-hop-self and no split-horizon)"]},
    {id:"failures",group:"Failures",title:"Failures: NHRP, IKEv2, MTU",
      summary:"Each failure ends where IOS XE really fails. A spoke that cannot register, or whose IKEv2 to the hub fails, has no EIGRP neighbor, so routes disappear; IKEv2 blocked between the spokes keeps traffic on the hub; a 1500-byte packet with DF does not fit Tunnel0's ip mtu.",
      presets:[
        {id:"not-registered",label:"PC-1 → PC-2, Spoke-2 not registered",flow:{...pc1pc2,unavailableSpine:"nhrp:spoke2"}},
        {id:"ike-hub",label:"PC-1 → Server-1, IKEv2 to the hub down",flow:{source:"pc1",destination:"server1",protocol:"TCP",dstPort:443,unavailableSpine:"ike:spoke1"}},
        {id:"ike-spokes",label:"PC-1 → PC-2, spoke-to-spoke IKEv2 blocked",flow:{...pc1pc2,shortcut:true,unavailableSpine:"ike:spoke1-spoke2"}},
        {id:"mtu",label:"PC-1 → Server-1, ping 1500 with DF",flow:{source:"pc1",destination:"server1",traffic:"ping-df"}}],
      verify:["show dmvpn  ({routers.hub1.name}: a spoke that is not registered is missing)",
        "show ip nhrp nhs detail  ({routers.spoke1.name}: the NHS without R when registrations go unanswered)",
        "show crypto ikev2 sa  (no READY SA to the peer); debug crypto ikev2 shows NO_PROPOSAL_CHOSEN",
        "show ip eigrp neighbors  (the spoke is missing on the hub)",
        "ping {endpoints.server1.ip} source {lans.lan1.gateway} size 1500 df-bit  ({routers.spoke1.name}: M M M M M, could not fragment)",
        "show ip interface Tunnel0 | include MTU  (ip mtu 1400)"]},
  ];

  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  // A fault names spokes: nhrp:<spoke>, ike:<spoke> or ike:<spokeA>-<spokeB>.
  const faultOk=(cfg,down)=>{
    if (down===undefined) return true;
    const m=/^(nhrp|ike):(.+)$/.exec(down), spokes=cfg.routers.filter((r)=>r.role==="spoke").map(({id})=>id);
    return Boolean(m)&&(spokes.includes(m[2])||m[1]==="ike"&&spokes.some((a)=>spokes.some((b)=>a!==b&&m[2]===a+"-"+b)));
  };
  const available=(preset,cfg)=>preset.flow.source!==preset.flow.destination&&Boolean(find(cfg,"endpoints",preset.flow.source))&&Boolean(find(cfg,"endpoints",preset.flow.destination))&&faultOk(cfg,preset.flow.unavailableSpine);
  function entitiesFor(pack,cfg) {
    const ids={endpoints:new Set(),lans:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const ep=find(cfg,"endpoints",id);
        if (ep) { ids.endpoints.add(ep.id); ids.lans.add(ep.lan); }
      }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),...cfg.routers.map(({id})=>({type:"routers",id}))];
  }

  return Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,entitiesFor});
})();

if (typeof module!=="undefined") module.exports=DmvpnPacks;
