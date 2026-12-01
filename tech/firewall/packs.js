"use strict";
// Firewall use cases (Cisco ASA / FTD): presets, verify commands, and the mapping-form schema.
// Generic helpers (find, label, applyValues, resolve) come from the core use-case kit.
const FirewallPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");

  const schema = {
    hosts:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"}],
    interfaces:[{key:"hw",label:"Hardware interface",type:"text"},{key:"ip",label:"Address/prefix",type:"text"},{key:"level",label:"Security level",type:"int"}],
    objects:[{key:"value",label:"Address or prefix",type:"text"}],
    routes:[{key:"prefix",label:"Prefix",type:"text"},{key:"nextHop",label:"Next hop",type:"text"}]
  };
  const typeLabels = {hosts:"Host",interfaces:"Interface",objects:"Network object",routes:"Route"};

  const packs = [
    {id:"pat",group:"NAT",title:"Inside → Internet (PAT)",
      summary:"PC-1 opens a web session to the Internet. No rule untranslates the destination, so the routing table picks outside. No ACL on inside: from security level 100 to 0 the implicit permit applies. Section 2 auto NAT (dynamic interface PAT) rewrites the source to the outside address.",
      presets:[
        {id:"pat",label:"PC-1 → Internet host",flow:{source:"pc1",destination:"inet1"}},
        {id:"outside-down",label:"Outside down: no route",flow:{source:"pc1",destination:"inet1",unavailableSpine:"outside"}}],
      verify:["packet-tracer input inside tcp {hosts.pc1.ip} 51000 {hosts.inet1.ip} 443 detailed  (ROUTE-LOOKUP egress outside, ACCESS-LIST Implicit Rule ALLOW, NAT Dynamic translate {hosts.pc1.ip}/51000 to the outside address, Action: allow)",
        "show nat detail  (Auto NAT Policies (Section 2): (inside) to (outside) source dynamic INSIDE-NET interface, translate_hits)",
        "show xlate local {hosts.pc1.ip}  (TCP PAT from inside:{hosts.pc1.ip}/51000 to outside:<outside address>/51000 flags ri)",
        "show route {hosts.inet1.ip}  (S* 0.0.0.0 0.0.0.0 via {routes.default.nextHop}, outside)"]},
    {id:"static",group:"NAT",title:"Internet → DMZ web (static NAT)",
      summary:"An Internet host connects to Web-1's public address. UN-NAT turns it into the real address before anything else, NAT divert sends it to dmz, and outside_in permits the real address. Port 80 is not in the ACL: implicit deny.",
      presets:[
        {id:"static",label:"Internet → Web-1 (443)",flow:{source:"inet1",destination:"web1",dstPort:443}},
        {id:"static-80",label:"Internet → Web-1 (80): implicit deny",flow:{source:"inet1",destination:"web1",dstPort:80}}],
      verify:["packet-tracer input outside tcp {hosts.inet1.ip} 51000 {objects.WEB1-PUBLIC.value} 443 detailed  (UN-NAT static: Untranslate {objects.WEB1-PUBLIC.value}/443 to {objects.obj-web1.value}/443, NAT divert to egress interface dmz; ACCESS-LIST outside_in ALLOW)",
        "show nat detail  (Section 2 line 1: (dmz) to (outside) source static obj-web1 WEB1-PUBLIC, untranslate_hits)",
        "show access-list outside_in  (line 1 permit tcp any object obj-web1 eq https, hitcnt)",
        "show asp drop  (acl-drop goes up for the port-80 attempt)"]},
    {id:"divert",group:"NAT",title:"NAT divert before routing",
      summary:"Un-NAT runs before the route lookup and can choose the egress interface itself (NAT divert). The routing table would send 203.0.113.10 back out of outside, its connected subnet; the static rule sends it to dmz. Without a NAT rule, routing decides.",
      presets:[
        {id:"divert",label:"To the public address: divert to dmz",flow:{source:"inet1",destination:"web1",dstPort:443}},
        {id:"routed",label:"PC-1 → Web-1: no NAT, routing decides",flow:{source:"pc1",destination:"web1",dstPort:443}}],
      verify:["show nat divert-table  (an entry from outside for {objects.WEB1-PUBLIC.value} toward dmz)",
        "show route {objects.WEB1-PUBLIC.value}  (directly connected, outside: routing alone would choose the wrong interface)",
        "packet-tracer input inside tcp {hosts.pc1.ip} 51000 {hosts.web1.ip} 443 detailed  (no UN-NAT phase; ROUTE-LOOKUP egress dmz)"]},
    {id:"vpn",group:"NAT",title:"VPN exemption: twice NAT beats PAT",
      summary:"Traffic from the inside network to the VPN partner must keep its real source. A Section 1 twice NAT identity rule (source and destination static, route-lookup) matches before the Section 2 PAT rule, so the source is not translated. The same host to the Internet still gets PAT.",
      presets:[
        {id:"vpn",label:"PC-1 → VPN partner: identity NAT",flow:{source:"pc1",destination:"vpn1"}},
        {id:"internet",label:"PC-1 → Internet: PAT",flow:{source:"pc1",destination:"inet1"}}],
      verify:["show nat detail  (Manual NAT Policies (Section 1) line 1: (inside) to (outside) source static INSIDE-NET INSIDE-NET destination static VPN-NET VPN-NET no-proxy-arp route-lookup)",
        "packet-tracer input inside tcp {hosts.pc1.ip} 51000 {hosts.vpn1.ip} 443 detailed  (UN-NAT static identity, NAT Static translate {hosts.pc1.ip}/51000 to {hosts.pc1.ip}/51000)",
        "show xlate  (NAT from inside:{objects.INSIDE-NET.value} to outside:{objects.INSIDE-NET.value} flags sIT, plus the matching VPN-NET line: static, identity, twice)"]},
    {id:"acl",group:"Access control",title:"ACLs match the real address",
      summary:"Since ASA 8.3 the interface ACL is checked after un-NAT, so it must name the real (untranslated) server address. outside_in permits obj-web1 (172.16.1.10). The mistaken ACL names the public 203.0.113.10, the pre-8.3 habit: it never matches, and the implicit deny drops the packet.",
      presets:[
        {id:"real",label:"ACL on the real IP: permitted",flow:{source:"inet1",destination:"web1",dstPort:443}},
        {id:"mapped",label:"ACL on the mapped IP: denied",flow:{source:"inet1",destination:"web1",dstPort:443,mistakenAcl:true}}],
      verify:["show running-config access-group  (access-group outside_in in interface outside)",
        "show access-list outside_in  (permit tcp any object obj-web1 eq https: the real address {objects.obj-web1.value})",
        "show access-list outside_in_mapped  (host {objects.WEB1-PUBLIC.value}: hitcnt=0 however much traffic arrives)",
        "packet-tracer input outside tcp {hosts.inet1.ip} 51000 {objects.WEB1-PUBLIC.value} 443 detailed  (with the mistaken ACL: ACCESS-LIST Implicit Rule DROP, Drop-reason: (acl-drop))"]},
    {id:"levels",group:"Access control",title:"Security levels without an ACL",
      summary:"Without an access-group the ASA 9.x defaults apply: higher to lower security level is permitted, lower to higher is denied, equal levels are denied unless same-security-traffic permit inter-interface is set. inside (100) reaches dmz (50); dmz cannot open a connection to inside.",
      presets:[
        {id:"high-low",label:"inside → dmz (100 → 50): permitted",flow:{source:"pc1",destination:"web1",dstPort:443}},
        {id:"low-high",label:"dmz → inside (50 → 100): denied",flow:{source:"web1",destination:"pc1",dstPort:443}}],
      verify:["show running-config nameif  (inside 100, dmz 50, outside 0; show interface ip brief lists them up)",
        "show running-config access-group  (none on inside or dmz)",
        "packet-tracer input dmz tcp {hosts.web1.ip} 51000 {hosts.pc1.ip} 443 detailed  (ACCESS-LIST Implicit Rule DROP)"]},
    {id:"state",group:"State",title:"Replies, state and asymmetric return",
      summary:"A reply matches the connection its first packet created: fast path, no ACL, and the xlate is reversed. When the first packet took another path, the firewall has no connection: a TCP packet that is not a SYN is dropped, whatever the ACL says.",
      presets:[
        {id:"reply",label:"Web-1 replies (static xlate)",flow:{source:"web1",destination:"inet1",srcPort:443,dstPort:51000,reply:true}},
        {id:"pat-reply",label:"Internet replies to PC-1 (PAT xlate)",flow:{source:"inet1",destination:"pc1",srcPort:443,dstPort:51000,reply:true}},
        {id:"asymmetric",label:"Asymmetric return: no SYN, dropped",flow:{source:"inet1",destination:"pc1",srcPort:443,dstPort:51000,asymmetric:true}}],
      verify:["show conn address {hosts.web1.ip}  (TCP outside {hosts.inet1.ip}:51000 dmz {hosts.web1.ip}:443, flags UIOB: initial SYN from outside)",
        "show xlate  (TCP PAT from inside:{hosts.pc1.ip}/51000 to outside:…/51000 flags ri; NAT from dmz:{objects.obj-web1.value} to outside:{objects.WEB1-PUBLIC.value} flags s)",
        "show asp drop  (First TCP packet not SYN (tcp-not-syn) for the asymmetric return)",
        "capture ASP type asp-drop tcp-not-syn  (then show capture ASP: the dropped ACK packets)"]},
  ];

  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  // Ports are fixed: the ACL and NAT rules decide, not a contract.
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  const available=(preset,cfg)=>{
    const f=preset.flow;
    return f.source!==f.destination&&Boolean(find(cfg,"hosts",f.source))&&Boolean(find(cfg,"hosts",f.destination))&&
      (!f.mistakenAcl||Boolean(cfg.mistakenAcl))&&(f.unavailableSpine===undefined||Boolean(find(cfg,"interfaces",f.unavailableSpine)));
  };
  const unavailableReason=(preset,cfg)=>preset.flow.mistakenAcl&&!cfg.mistakenAcl?"needs mistakenAcl in the configuration (the ACL to apply instead)":undefined;
  // The config a use case needs: its hosts and their interfaces, plus the objects the rules use and the routes.
  function entitiesFor(pack,cfg) {
    const hosts=new Set(), ifs=new Set();
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const h=find(cfg,"hosts",id);
        if (h) { hosts.add(h.id); ifs.add(h.interface); }
      }
    return [...[...hosts].map((id)=>({type:"hosts",id})),...[...ifs].map((id)=>({type:"interfaces",id})),
      ...cfg.objects.map(({id})=>({type:"objects",id})),...cfg.routes.map(({id})=>({type:"routes",id}))];
  }

  const kit=Core.useCaseKit({schema,typeLabels,packs,available,unavailableReason,resolveFlow,entitiesFor});
  // One kit per vendor dialect: PAN-OS, FortiOS, the SRX and Check Point have their own use cases (tech/firewall/panos.js, fortios.js, srx.js, checkpoint.js).
  const panos=()=>(typeof PanosLab!=="undefined"?PanosLab:require("./panos.js")).useCases;
  const fortios=()=>(typeof FortiosLab!=="undefined"?FortiosLab:require("./fortios.js")).useCases;
  const srx=()=>(typeof SrxLab!=="undefined"?SrxLab:require("./srx.js")).useCases;
  const checkpoint=()=>(typeof CheckpointLab!=="undefined"?CheckpointLab:require("./checkpoint.js")).useCases;
  return {...kit,forDialect:(d)=>d==="panos"?panos():d==="fortios"?fortios():d==="srx"?srx():d==="checkpoint"?checkpoint():kit};
})();

if (typeof module!=="undefined") module.exports=FirewallPacks;
