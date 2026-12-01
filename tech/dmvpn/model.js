"use strict";
// DMVPN forwarding model (Cisco IOS XE 17.x: mGRE, NHRP, IKEv2/IPsec tunnel protection, EIGRP named mode over Tunnel0).
// trace() is a pure function returning a Packet Walk run.
//
// What it models:
// - The routing table of each router, derived from the EIGRP design knobs on the hub's af-interface Tunnel0 (summary-address,
//   next-hop-self, split-horizon), not stored: Phase 3 is the lab, Phase 2 is the same lab with other knobs (flow.phase2,
//   flow.phase2Summary). A spoke with no EIGRP neighbor (NHRP registration rejected, IKEv2 to the hub down) learns nothing.
// - The NHRP cache: the static NHS mapping on the spokes, the hub's dynamic entries from registration, and the dynamic
//   entries a resolution reply installs (Phase 3: an H route for the destination prefix; Phase 2: the next hop's mapping).
// - Via the hub: the hub decrypts, routes, and (Phase 3, ip nhrp redirect) sends an NHRP redirect when the packet leaves
//   Tunnel0, the NHRP network it came in on. Phase 2: the first packets go via the NHS while the spoke resolves the next hop.
// - GRE (4 bytes, 8 with tunnel key) in a delivery header with the NBMA addresses, then ESP (transport or tunnel mode):
//   every size is arithmetic from the transform set. ip mtu with DF: drop and ICMP 3/4; without DF: fragments before GRE.
const DmvpnLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix,ipString}=Core.net;
  const standby=["Route","NHRP","GRE","IPsec"];
  const orig="Original packet", ovl="DMVPN · GRE over IPsec";
  // ESP per transform: IV, the block the payload + trailer is padded to, ICV (RFC 4106 GCM: 8-byte IV, 4-byte
  // alignment, 16-byte ICV; RFC 3602 CBC: 16-byte IV and block; RFC 4868 HMAC-SHA-256-128: 16-byte ICV).
  const ciphers={"esp-gcm 256":{iv:8,block:4,icv:16,name:"AES-GCM 256"},"esp-gcm 128":{iv:8,block:4,icv:16,name:"AES-GCM 128"},
    "esp-aes 256 esp-sha256-hmac":{iv:16,block:16,icv:16,name:"AES-CBC 256 + HMAC-SHA-256"},"esp-aes 128 esp-sha256-hmac":{iv:16,block:16,icv:16,name:"AES-CBC 128 + HMAC-SHA-256"}};

  // payload = the bytes after the delivery header (GRE + inner packet). Tunnel mode carries the delivery header inside ESP too.
  function espSize(transform,mode,payload) {
    const c=ciphers[transform], inner=payload+(mode==="tunnel"?20:0), pad=(c.block-(inner+2)%c.block)%c.block;
    const esp=8+c.iv+inner+pad+2+c.icv;
    return {header:8,iv:c.iv,payload:inner,pad,trailer:2,icv:c.icv,esp,outer:20+esp};
  }

  // The design the walk uses: the lab's knobs (Phase 3), or Phase 2 (no summary, no next-hop-self, no split-horizon,
  // no redirect or shortcut), or Phase 2 with the hub's summary kept.
  function designFor(cfg,index,flow) {
    const g=cfg.routing, keep=Boolean(flow.phase2Summary), p2=keep||Boolean(flow.phase2);
    return {phase:p2?2:3,name:keep?"Phase 2 with the hub summary":p2?"Phase 2":"Phase 3",summary:p2&&!keep?undefined:g.summary,
      nextHopSelf:p2?false:g.nextHopSelf,splitHorizon:p2?false:g.splitHorizon,redirect:!p2&&Boolean(index.hub.nhrp.redirect),
      shortcut:Boolean(flow.shortcut),isolated:new Set()};
  }

  const lansOf=(cfg,id)=>cfg.lans.filter((l)=>l.router===id);
  const overlay=(index)=>{const p=parsePrefix(index.hub.tunnel.ip+"/"+index.hub.tunnel.mask);return ipString(p.network)+"/"+p.length;};
  // The routing table (global, the overlay VRF) of one router. design.isolated: spokes with no EIGRP neighbor on Tunnel0.
  function rib(cfg,index,id,design) {
    const r=index.routers.get(id), hub=index.hub, iso=design.isolated??new Set(), out=[];
    const add=(prefix,code,ad,nh,iface,extra)=>out.push({prefix,code,ad,nh,iface,...extra});
    for (const l of lansOf(cfg,id)) add(l.prefix,"C",0,undefined,l.interface);
    add(overlay(index),"C",0,undefined,"Tunnel0");
    if (iso.has(id)) return out;
    const up=[...index.spokes.values()].filter((s)=>!iso.has(s.id));
    const sum=design.summary?parsePrefix(design.summary):null;
    const covered=(p)=>{const q=parsePrefix(p);return Boolean(sum)&&q.length>=sum.length&&inPrefix(sum,q.network);};
    // The summary exists (Null0 on the hub, advertised out Tunnel0) while one of its components is in the hub's topology table.
    const hasSummary=Boolean(sum)&&[...lansOf(cfg,hub.id),...up.flatMap((s)=>lansOf(cfg,s.id))].some((l)=>covered(l.prefix));
    if (r.role==="hub") {
      for (const s of up) for (const l of lansOf(cfg,s.id)) add(l.prefix,"D",90,s.tunnel.ip,"Tunnel0",{from:s.id});
      if (hasSummary) add(design.summary,"D",5,undefined,"Null0",{summary:true});
      return out;
    }
    for (const l of lansOf(cfg,hub.id)) if (!covered(l.prefix)) add(l.prefix,"D",90,hub.tunnel.ip,"Tunnel0",{from:hub.id});
    // Another spoke's LAN reaches this spoke only without split horizon (learned on Tunnel0, sent back out Tunnel0).
    if (!design.splitHorizon) for (const s of up) if (s.id!==id) for (const l of lansOf(cfg,s.id))
      if (!covered(l.prefix)) add(l.prefix,"D",90,design.nextHopSelf?hub.tunnel.ip:s.tunnel.ip,"Tunnel0",{from:s.id});
    if (hasSummary) add(design.summary,"D",90,hub.tunnel.ip,"Tunnel0",{summary:true,from:hub.id});
    return out;
  }
  const lpm=(routes,ip)=>routes.filter((r)=>inPrefix(parsePrefix(r.prefix),ipNumber(ip)))
    .sort((a,b)=>parsePrefix(b.prefix).length-parsePrefix(a.prefix).length||a.ad-b.ad)[0];
  const routeText=(r)=>r.code==="C"?"C "+r.prefix+" is directly connected, "+r.iface:r.iface==="Null0"?"D "+r.prefix+" is a summary, Null0 (AD "+r.ad+")":
    r.code==="H"?"H "+r.prefix+" [250/1] via "+r.nh+", Tunnel0":r.override?"D % "+r.prefix+" via "+r.nh+", Tunnel0 (next-hop override "+r.override+")":
    "D "+r.prefix+" via "+r.nh+", Tunnel0 (AD "+r.ad+")";

  // Faults (flow.unavailableSpine): nhrp:<spoke> (registration rejected), ike:<spoke> (IKEv2 to the hub fails),
  // ike:<spokeA>-<spokeB> (UDP 500/4500 blocked between two spokes).
  function faults(index,down) {
    const f={unreg:new Set(),ike:new Set(),pairs:[]}, m=/^(nhrp|ike):(.+)$/.exec(String(down??""));
    if (!m) return f;
    if (m[1]==="nhrp"&&index.spokes.has(m[2])) f.unreg.add(m[2]);
    else if (m[1]==="ike"&&index.spokes.has(m[2])) f.ike.add(m[2]);
    else if (m[1]==="ike") for (const a of index.spokes.keys()) for (const b of index.spokes.keys()) if (a!==b&&m[2]===a+"-"+b) f.pairs.push([a,b]);
    return f;
  }
  // Deterministic, illustrative SPIs: the inbound SPI the receiver chose for this pair (≈).
  const spi=(from,to)=>{let h=2166136261;for (const ch of from+">"+to) h=Math.imul(h^ch.charCodeAt(0),16777619)>>>0;return "0x"+(h|0x10000000).toString(16).toUpperCase().slice(-8);};

  function checkFor(s,c) {
    const ck=(on,cmd,why,approx=false)=>({on,cmd,why,approx});
    const R=(id)=>c.index.routers.get(id).name;
    switch (s.id) {
      case "ingress": return ck(R(s.at),"show ip interface "+c.sLan.interface,c.sLan.interface+" is up, line protocol is up; Internet address is "+c.sLan.gateway+"/"+c.sLan.prefix.split("/")[1]+": the gateway "+c.src.name+" uses");
      case "lookup": return c.route?.code==="H"?ck(R(s.at),"show ip route nhrp","H "+c.dLan.prefix+" [250/1] via "+c.nh+", ≈00:00:12, Tunnel0: installed by the resolution reply",true)
        :ck(R(s.at),"show ip route "+c.dstIp,"Routing entry for "+c.route.prefix+" … Known via \"eigrp "+c.cfg.routing.as+"\", distance 90: * "+c.route.nh+", via Tunnel0");
      case "nhrp": return c.nhrp.kind==="static"?ck(R(s.at),"show ip nhrp nhs detail","Tunnel0: "+c.nh+" RE NBMA Address: "+c.peer.nbma.ip+" priority = 0 cluster = 0 (RE = responding, the registration was answered)",true)
        :c.nhrp.kind==="miss"?ck(R(s.at),"show ip nhrp traffic interface Tunnel0","Resolution Request sent grows; show ip nhrp lists "+c.nh+" as incomplete until the reply arrives",true)
        :c.nhrp.kind==="shortcut"?ck(R(s.at),"show dmvpn detail","peer NBMA "+c.peer.nbma.ip+", tunnel "+c.peer.tunnel.ip+", state UP, attribute D (dynamic); "+c.dLan.prefix+" listed with attribute DT1 (T1: route installed by NHRP)",true)
        :ck(R(s.at),"show ip nhrp "+c.nh,c.nh+"/32 via "+c.nh+" Tunnel0 created ≈00:12:40, expire ≈00:07:20 Type: dynamic, Flags: "+(c.nhrp.kind==="registered"?"registered used nhop":"router nhop")+" NBMA address: "+c.peer.nbma.ip,true);
      case "encap": return c.mtuDrop?ck(R(s.at),"show ip interface Tunnel0 | include MTU","MTU is "+c.S.tunnel.mtu+" bytes: a "+c.size+"-byte packet with DF set cannot leave Tunnel0")
        :ck(R(s.at),"show interfaces Tunnel0","Tunnel source "+c.S.nbma.ip+" ("+c.S.nbma.interface+"), destination dynamic; Tunnel protocol/transport multi-GRE/IP"+(c.S.tunnel.key!==undefined?", key 0x"+c.S.tunnel.key.toString(16).toUpperCase():"")+(c.S.nbma.vrf?"; Tunnel vrf \""+c.S.nbma.vrf+"\"":"")+"; Tunnel protection via IPSec (profile \"DMVPN\")");
      case "crypto": return ck(R(s.at),"show crypto ipsec sa peer "+c.peer.nbma.ip,"protected vrf: (none), local ident "+c.S.nbma.ip+"/255.255.255.255/47/0, remote ident "+c.peer.nbma.ip+"/255.255.255.255/47/0; #pkts encaps grows; outbound esp sas: spi: "+c.spiOut+" ("+c.cfg.crypto.transform+", "+c.cfg.crypto.mode+")",true);
      case "transit": return ck(c.S.name,c.S.nbma.vrf?"show ip route vrf "+c.S.nbma.vrf+" "+c.peer.nbma.ip:"show ip route "+c.peer.nbma.ip,"the underlay route"+(c.S.nbma.vrf?" in front-door VRF "+c.S.nbma.vrf:"")+" (typically a default route to the ISP) carries the ESP packet to "+c.peer.nbma.ip);
      case "hub-decrypt": return ck(c.hub.name,"show crypto ipsec sa peer "+c.S.nbma.ip,"#pkts decaps grows on the SA from "+c.S.name+"; inbound esp sas: spi: "+c.spiIn,true);
      case "hub": return c.redirect?ck(c.hub.name,"show ip nhrp traffic interface Tunnel0","Redirect sent grows: traffic indications to "+c.S.name+" ("+c.srcIp+" → "+c.dstIp+")",true)
        :ck(c.hub.name,"show ip route "+c.dstIp,"Routing entry for "+c.hubRoute.prefix+", Known via \"eigrp "+c.cfg.routing.as+"\", distance 90: * "+c.hubRoute.nh+", via Tunnel0 (learned from "+c.D.name+")");
      case "hub-encrypt": return ck(c.hub.name,"show crypto ipsec sa peer "+c.D.nbma.ip,"#pkts encaps grows on the SA to "+c.D.name+"; outbound esp sas: spi: "+c.spiHub,true);
      case "transit-2": return ck(c.hub.name,c.hub.nbma.vrf?"show ip route vrf "+c.hub.nbma.vrf+" "+c.D.nbma.ip:"show ip route "+c.D.nbma.ip,"the hub's underlay route to "+c.D.nbma.ip);
      case "decrypt": return ck(c.D.name,"show crypto ipsec sa peer "+c.last.nbma.ip,"#pkts decaps grows on the SA from "+c.last.name+"; inbound esp sas: spi: "+c.spiLast,true);
      case "decap": return ck(c.D.name,"show ip route "+c.dstIp,"Routing entry for "+c.dLan.prefix+": directly connected, via "+c.dLan.interface);
      case "deliver": return ck(c.D.name,"show ip arp "+c.dstIp,"Internet "+c.dstIp+" … ARPA "+c.dLan.interface+": the host's MAC on the LAN",true);
      default: return c.stopCheck??ck(c.nodes[s.at].label,"show ip route "+c.dstIp,"% Network not in table");
    }
  }

  // The header stack per step, outermost first. Sizes from the transform set, the GRE key and the inner length.
  function packetsFor(steps,c) {
    const set=(stack,id,key,val)=>stack.map((l)=>l.id===id?{...l,fields:l.fields.map(([k,v])=>[k,k===key?val:v])}:l);
    const get=(stack,id,key)=>stack.find((l)=>l.id===id)?.fields.find(([k])=>k===key)?.[1];
    const ttlDown=(stack)=>set(stack,"ip","TTL",String(Number(get(stack,"ip","TTL"))-1));
    const l4=(len)=>{const h=c.protocol==="TCP"?20:8;return c.protocol==="ICMP"?{id:"l4",name:"ICMP",group:orig,fields:[["type","echo request"],["bytes","8 + "+(len-28)]]}:
      {id:"l4",name:c.protocol,group:orig,fields:[["ports",c.srcPort+" → "+c.dstPort],["bytes",h+" + "+(len-20-h)]]};};
    const arrival=[{id:"ip",name:"IP",group:orig,fields:[["src",c.srcIp],["dst",c.dstIp],["TTL","64"],["length",String(c.size)],["flags",c.df?"DF":"none"]],approx:["TTL"]},l4(c.size)];
    const inner=(stack)=>stack.filter((l)=>l.group===orig);
    const gre=(r)=>({id:"gre",name:"GRE",group:ovl,fields:[["protocol type","0x0800 (IPv4)"],...(r.tunnel.key!==undefined?[["key",String(r.tunnel.key)]]:[]),["bytes",String(r.tunnel.key!==undefined?8:4)]]});
    const greLen=(r)=>r.tunnel.key!==undefined?8:4;
    const delivery=(a,b,len,id="outer-ip",name="Outer IP")=>({id,name,group:ovl,fields:[["src",a.nbma.ip],["dst",b.nbma.ip],["TTL","255"],["protocol","47 (GRE)"],["length",String(len)]]});
    const plain=(a,b,stack)=>{const ins=inner(stack), len=Number(get(ins,"ip","length"));return [delivery(a,b,20+greLen(a)+len),gre(a),...ins];};
    const sealed=(a,b,stack,spiVal)=>{
      const ins=inner(stack), len=Number(get(ins,"ip","length")), z=espSize(c.cfg.crypto.transform,c.cfg.crypto.mode,greLen(a)+len), tun=c.cfg.crypto.mode==="tunnel";
      return [{id:"outer-ip",name:"Outer IP",group:ovl,fields:[["src",a.nbma.ip],["dst",b.nbma.ip],["TTL","255"],["protocol","50 (ESP)"],["length",String(z.outer)]]},
        {id:"esp",name:"ESP",group:ovl,fields:[["SPI",spiVal],["seq","1"],["bytes","8 + "+z.iv+" IV"]],approx:["SPI","seq"],enc:true},
        ...(tun?[delivery(a,b,20+greLen(a)+len,"gre-ip","GRE IP")]:[]),gre(a),...ins,
        {id:"esp-trailer",name:"ESP trailer",group:ovl,fields:[["pad",String(z.pad)],["pad length · next header",z.pad+" · "+(tun?"4 (IPv4)":"47 (GRE)")],["ICV",String(z.icv)]]}];
    };
    return Xray.walk(steps,arrival,(s,stack)=>({
      lookup:()=>({stack:ttlDown(stack),read:{ip:["dst"]}}),
      encap:()=>{
        if (c.mtuDrop) return {read:{ip:["length","flags"]}};
        let ins=inner(stack);
        if (c.frag) { ins=set(set(ins,"ip","length",String(c.frag.first)),"ip","flags","MF (fragment 1 of "+c.frag.count+")"); ins=[ins[0],l4(c.frag.first)]; }
        return {stack:plain(c.S,c.peer,ins),read:{ip:["length"]}};
      },
      crypto:()=>({stack:sealed(c.S,c.peer,stack,c.spiOut)}),
      transit:()=>({read:{"outer-ip":["dst"]}}),
      "hub-decrypt":()=>({stack:plain(c.S,c.hub,stack),read:{esp:["SPI"]}}),
      hub:()=>({stack:ttlDown(inner(stack)),read:{ip:["dst"]}}),
      "hub-encrypt":()=>({stack:sealed(c.hub,c.D,stack,c.spiHub)}),
      "transit-2":()=>({read:{"outer-ip":["dst"]}}),
      decrypt:()=>({stack:plain(c.last,c.D,stack),read:{esp:["SPI"]}}),
      decap:()=>({stack:ttlDown(inner(stack)),read:{ip:["dst"]}}),
      stop:()=>({stack:inner(stack),read:{ip:["dst"]}}),
    })[s.id]?.());
  }

  function trace(cfg,index,flow) {
    const protocol=flow.traffic==="ping-df"||flow.traffic==="ping"?"ICMP":flow.protocol??"TCP", dstPort=flow.dstPort??443, srcPort=flow.srcPort??51000;
    const src=index.endpoints.get(flow.source), dst=index.endpoints.get(flow.destination);
    if (!src||!dst) throw new Error("Pick a source and a destination host.");
    const sLan=index.lans.get(src.lan), dLan=index.lans.get(dst.lan), S=index.routers.get(sLan.router), D=index.routers.get(dLan.router), hub=index.hub;
    const F=faults(index,flow.unavailableSpine), design=designFor(cfg,index,flow);
    design.isolated=new Set([...F.unreg,...F.ike]);
    const blocked=(a,b)=>F.pairs.some(([x,y])=>x===a&&y===b||x===b&&y===a);
    // flow.traffic "ping-df" / "ping": ping size 1500 with or without df-bit (the MTU walks); else flow.size (default 1400) and flow.df (default set).
    const ping=flow.traffic==="ping-df"||flow.traffic==="ping";
    const size=flow.size??(ping?1500:1400), df=ping?flow.traffic==="ping-df":flow.df??true;
    const R=(tunnelIp)=>cfg.routers.find((r)=>r.tunnel.ip===tunnelIp);

    // ---- Nodes and links: the hub in the middle of the routers, the transport(s) above ----
    const spokes=[...index.spokes.keys()], half=Math.ceil(spokes.length/2);
    const order=[...spokes.slice(0,half),hub.id,...spokes.slice(half)];
    const plan=Core.layout.fabric(order,cfg.transports.map(({id})=>id),[...new Set([hub.id,S.id,D.id])]), xyz=plan.xyz;
    const nodes={};
    for (const r of cfg.routers) nodes[r.id]={type:"Router",label:r.name,tag:r.role,xyz:xyz[r.id],...(plan.compact.has(r.id)?{compact:true}:{pipeline:true,standby})};
    for (const t of cfg.transports) nodes[t.id]={type:"Transport",label:t.name,xyz:xyz[t.id]};
    nodes.web={type:"Endpoint",label:src.name,port:sLan.interface+" · "+sLan.prefix,xyz:[xyz[S.id][0],0,3.5]};
    nodes.app={type:"Endpoint",label:dst.name,port:dLan.interface+" · "+dLan.prefix,xyz:[xyz[D.id][0]+(D.id===S.id?1.5:0),0,3.5]};
    const links=[["web",S.id],["app",D.id],...cfg.routers.map((r)=>[r.id,r.nbma.transport]),
      ...spokes.map((id)=>[hub.id,id,F.unreg.has(id)?{kind:"down",label:"NHRP not registered"}:F.ike.has(id)?{kind:"down",label:"IKEv2 down"}:{kind:"control"}])];

    const steps=[], c={cfg,index,nodes,src,dst,sLan,dLan,S,D,hub,srcIp:src.ip,dstIp:dst.ip,protocol,srcPort,dstPort,size,df};
    const add=(at,id,label,title,detail,facts,extra)=>steps.push({id,label,title,at,detail,facts,...extra});
    let outcome="deliver", stopText;
    const result=()=>{
      for (const s of steps) s.check=checkFor(s,c);
      const packet=packetsFor(steps,c);
      return {nodes,links,steps,outcome,spine:steps.find((s)=>s.id==="transit")?.at,local:false,protocol,dstPort,srcPort,source:src,destination:dst,host:dst.name,
        packet,design:design.name,shortcut:["shortcut","resolved"].includes(c.nhrp?.kind)?"in use":design.shortcut?"asked for, not in use":"not asked for",size,df,...(stopText?{stopText}:{})};
    };
    const stop=(at,label,title,detail,facts,check,o="unreachable")=>{ c.stopCheck=check; add(at,"stop",label,title,detail,facts); outcome=o; stopText=title; return result(); };
    const bytes=protocol==="ICMP"?"ICMP echo":protocol+"/"+dstPort;
    // Why a spoke has no EIGRP neighbor on Tunnel0: the cause chain.
    const cause=(r)=>F.ike.has(r.id)?"IKEv2 between "+r.name+" ("+r.nbma.ip+") and "+hub.name+" ("+hub.nbma.ip+") fails: "+hub.name+" answers NO_PROPOSAL_CHOSEN (no proposal in common). With tunnel protection every GRE packet to the hub, the NHRP registration and the EIGRP hellos too, must go through IPsec, so none of them passes: "+r.name+" is not registered and has no EIGRP neighbor on Tunnel0."
      :hub.name+" rejects "+r.name+"'s NHRP registration (ip nhrp authentication does not match). The hub has no NHRP entry and no dynamic multicast mapping for "+r.tunnel.ip+": its EIGRP hellos never go to "+r.name+", and it cannot send unicast to "+r.tunnel.ip+" either, so the adjacency never comes up (retry limit exceeded).";
    const causeCheck=(r,on)=>F.ike.has(r.id)?{on,cmd:"show crypto ikev2 sa remote "+(on===hub.name?r.nbma.ip:hub.nbma.ip),why:"no IKEv2 SA in READY state: IKEv2 fails with NO_PROPOSAL_CHOSEN (debug crypto ikev2 shows it)",approx:false}
      :on===hub.name?{on,cmd:"show dmvpn",why:"no peer with NBMA "+r.nbma.ip+" and tunnel "+r.tunnel.ip+" in the list: "+r.name+" never registered",approx:false}
      :{on,cmd:"show ip nhrp nhs detail",why:hub.tunnel.ip+" listed without R: registration requests sent, no reply (the hub drops them on the authentication mismatch)",approx:true};

    add(S.id,"ingress","LAN","Receive on "+sLan.interface,src.name+" ("+src.ip+") sends "+bytes+" to "+dst.name+" ("+dst.ip+"): "+size+" bytes"+(df?" with DF set":"")+". "+S.name+" receives it on "+sLan.interface+" ("+sLan.gateway+
      ", the hosts' gateway) in the global routing table, where Tunnel0 and the LANs live; "+S.nbma.interface+(S.nbma.vrf?" sits in front-door VRF "+S.nbma.vrf+", so the Internet never sees the overlay routes.":" faces the Internet."),
      [["Interface",sLan.interface],["Source",src.ip],["Destination",dst.ip],["Size",size+" bytes"+(df?", DF":"")]]);
    if (S.id===D.id) return stop(S.id,"Local","Same router: not DMVPN","Both hosts sit behind "+S.name+": the packet is routed between its own interfaces and never enters Tunnel0. This twin models traffic that crosses the overlay.",[["Destination",dst.ip]],undefined,"unsupported");

    // ---- Route lookup on the source router ----
    const sRib=rib(cfg,index,S.id,design), ttl=[["Inner TTL","64 → 63 (≈ the host's initial TTL)"]];
    let route=lpm(sRib,dst.ip);
    const s2s=S.role==="spoke"&&D.role==="spoke";
    if (!route||route.iface==="Null0") {
      const why=design.isolated.has(S.id)?cause(S)+" So "+S.name+" learned no route over the overlay.":design.isolated.has(D.id)?cause(D):"";
      return stop(S.id,"Lookup","No route to "+dst.ip+(route?" (summary to Null0)":""),(why?why+" ":"")+(route?routeText(route)+": the hub's own summary discard route, so the packet is dropped (ICMP unreachable to "+src.ip+").":
        "The global routing table has no route for "+dst.ip+(S.nbma.vrf?" and no default: the default route lives in front-door VRF "+S.nbma.vrf+" (toward the ISP) and is never used for overlay traffic":"")+". The packet is dropped and "+S.name+" sends ICMP unreachable to "+src.ip+"."),
        [["Route",route?routeText(route):"none (global table)"],...(design.isolated.has(S.id)?[["EIGRP neighbors on Tunnel0","none"],[F.ike.has(S.id)?"IKEv2":"NHRP",F.ike.has(S.id)?"NO_PROPOSAL_CHOSEN":"registration rejected"]]:[])],
        design.isolated.has(S.id)?causeCheck(S,S.name):design.isolated.has(D.id)&&S.role==="hub"?causeCheck(D,S.name):undefined);
    }
    // Phase 3: a shortcut installs an NHRP (H) route for the destination prefix, more specific than the summary (or a
    // next-hop override % on an equal EIGRP route). It needs the redirect, ip nhrp shortcut and IKEv2 between the spokes.
    const viaHub=route.nh===hub.tunnel.ip;
    const hubRoute=s2s?lpm(rib(cfg,index,hub.id,design),dst.ip):undefined;
    let shortcutWhy="";
    if (s2s&&design.shortcut) shortcutWhy=design.phase===2?(design.summary&&viaHub?"the summary's next hop is the hub, so nothing triggers a resolution (Phase 2 has no redirect)":blocked(S.id,D.id)?"IKEv2 between "+S.name+" and "+D.name+" is blocked (UDP 500/4500), so the resolution reply never arrives":"")
      :!viaHub?"":!design.redirect?hub.name+" has no ip nhrp redirect":!S.nhrp.shortcut?S.name+" has no ip nhrp shortcut":blocked(S.id,D.id)?"IKEv2 between "+S.name+" and "+D.name+" is blocked (UDP 500/4500): the resolution reply, sent over the spoke-to-spoke tunnel, never arrives":
      hubRoute?.iface!=="Tunnel0"?hub.name+" has no route to "+dst.ip:"";
    const h3=design.phase===3&&s2s&&design.shortcut&&viaHub&&!shortcutWhy;
    if (h3) route=route.prefix===dLan.prefix?{...route,nh:D.tunnel.ip,override:D.tunnel.ip}:{prefix:dLan.prefix,code:"H",ad:250,nh:D.tunnel.ip,iface:"Tunnel0"};
    const nh=route.nh; c.route=route; c.nh=nh;
    const lookupDetail=route.code==="H"?"An NHRP route is in the table: "+routeText(route)+". It is more specific than the summary "+design.summary+", which stays. How it got there: (1) the first packet went via "+hub.name+", which saw it leave Tunnel0, the NHRP network it came in on, and sent "+S.name+" an NHRP redirect (traffic indication); (2) "+S.name+" sent a resolution request for the destination host "+dst.ip+" toward the hub, which forwarded it to "+D.name+"; (3) "+D.name+", which owns "+dLan.prefix+", ran IKEv2 to "+S.name+"'s NBMA "+S.nbma.ip+"; (4) it answered over that tunnel with a resolution reply for the whole prefix "+dLan.prefix+" at "+D.tunnel.ip+" / NBMA "+D.nbma.ip+"; (5) "+S.name+" installed the H route (AD 250)."
      :route.override?"The resolution reply carried "+dLan.prefix+", the same prefix as the EIGRP route, so NHRP does not add a route: it overrides the next hop (% in the table) to "+nh+"."
      :route.summary?"EIGRP named mode (AS "+cfg.routing.as+") runs over Tunnel0. "+S.name+" has no route for "+dLan.prefix+": "+hub.name+" sends the spokes only the summary "+route.prefix+" (summary-address under af-interface Tunnel0), with itself as next hop."+(design.phase===3?" Phase 3 does not need the spokes to see each other's routes: the hub will redirect.":(design.shortcut?"":" With the summary kept in Phase 2 the next hop is always the hub, so a resolution is never triggered."))
      :S.role==="hub"?hub.name+" learned "+route.prefix+" over EIGRP from "+R(nh).name+", whose Tunnel0 address "+nh+" is the next hop.":
      route.from===hub.id?hub.name+" advertises its LAN "+route.prefix+" over EIGRP on Tunnel0 with itself as next hop.":
      "Without split horizon on its Tunnel0 "+hub.name+" sends "+index.routers.get(route.from).name+"'s "+route.prefix+" back out Tunnel0, and "+(design.nextHopSelf?"next-hop-self makes itself the next hop.":"with no next-hop-self the next hop stays "+nh+": "+S.name+" can go straight to "+R(nh).name+", once NHRP knows its NBMA address.");
    add(S.id,"lookup","Route",route.code==="H"?"NHRP shortcut route "+route.prefix:"Route "+route.prefix+" via "+nh,lookupDetail+" The next hop is a tunnel address, so the NHRP cache has to map it to an NBMA address."+(s2s&&shortcutWhy?" No shortcut: "+shortcutWhy+".":""),
      [["Route",routeText(route)],["Next hop",nh+" (Tunnel0)"],...ttl,...(s2s&&design.shortcut&&(h3||shortcutWhy)?[["Shortcut",h3?"installed":"none: "+shortcutWhy]]:[])]);

    // ---- NHRP: tunnel address → NBMA ----
    let peer, nhrp;
    if (S.role==="spoke"&&nh===hub.tunnel.ip) { peer=hub; nhrp={kind:"static"}; }
    else if (S.role==="hub") { peer=R(nh); nhrp={kind:"registered"}; }
    else if (h3) { peer=D; nhrp={kind:"shortcut"}; }
    else if (design.shortcut&&!blocked(S.id,D.id)) { peer=R(nh); nhrp={kind:"resolved"}; }
    else { peer=hub; nhrp={kind:"miss"}; }
    c.peer=peer; c.nhrp=nhrp;
    const nhrpText={static:"The NHS mapping is static (ip nhrp nhs "+hub.tunnel.ip+" nbma "+hub.nbma.ip+" multicast): "+S.name+" registers with it every third of the hold time, and EIGRP hellos (multicast) go to it too.",
      registered:peer.name+" registered with "+hub.name+" (NHRP registration request over its tunnel): a dynamic entry "+nh+" → "+peer.nbma.ip+", and ip nhrp map multicast dynamic adds it to the hub's multicast list, so EIGRP hellos reach it.",
      shortcut:"The resolution reply installed a dynamic entry for "+dLan.prefix+" and for "+nh+" → "+D.nbma.ip+" (show dmvpn lists the prefix with attribute DT1, route installed). The packet goes straight to "+D.name+".",
      resolved:"The resolution request for "+nh+" (Phase 2 resolves the next hop's tunnel address) went to the NHS and on to "+D.name+", whose reply installed a dynamic entry "+nh+" → "+D.nbma.ip+". From now on the packet goes straight to "+D.name+".",
      miss:"The NHRP cache has no entry for "+nh+". "+S.name+" sends an NHRP resolution request for "+nh+" to its NHS "+hub.tunnel.ip+" and, meanwhile, forwards the packet to the NHS: it is not dropped. "+(blocked(S.id,D.id)?"The reply never arrives (IKEv2 between the spokes is blocked), so every packet keeps going via the hub.":"Once the reply arrives, the next packets go straight to "+D.name+".")}[nhrp.kind];
    add(S.id,"nhrp","NHRP",nhrp.kind==="miss"?"NHRP miss for "+nh+": send via the NHS":"NHRP: "+nh+" is at "+peer.nbma.ip,nhrpText+" NHRP network-id "+S.nhrp.networkId+" on Tunnel0.",
      [["Next hop",nh],["NBMA",nhrp.kind==="miss"?"unknown → via NHS "+hub.nbma.ip:peer.nbma.ip],["Entry",{static:"static (NHS mapping)",registered:"dynamic, from "+peer.name+"'s registration",shortcut:"dynamic, from the resolution reply ("+dLan.prefix+")",resolved:"dynamic, from the resolution reply ("+nh+"/32)",miss:"none: resolution request sent to "+hub.tunnel.ip}[nhrp.kind]]]);

    // ---- GRE and the tunnel MTU ----
    const mtu=S.tunnel.mtu, gl=S.tunnel.key!==undefined?8:4;
    const fitMax=()=>{let L=S.nbma.mtu??1500;while (L>0&&espSize(cfg.crypto.transform,cfg.crypto.mode,gl+L).outer>(S.nbma.mtu??1500)) L--;return L;};
    c.mtuDrop=size>mtu&&df;
    if (size>mtu&&!df) { const first=20+Math.floor((mtu-20)/8)*8; c.frag={first,count:1+Math.ceil((size-first)/(first-20))}; }
    const wire=c.frag?c.frag.first:size;
    if (c.mtuDrop) {
      add(S.id,"encap","GRE",size+" bytes > ip mtu "+mtu+": dropped","Tunnel0 has ip mtu "+mtu+", Cisco's recommended value for DMVPN: it leaves headroom under the "+(S.nbma.mtu??1500)+"-byte underlay for GRE, ESP and the worst cases (NAT-T, tunnel mode, CBC padding); with "+cfg.crypto.transform+" in "+cfg.crypto.mode+" mode alone the underlay would take inner packets up to "+fitMax()+" bytes. The packet is "+size+" bytes with DF set, so "+S.name+" may not fragment it: it drops it and sends "+src.name+
        " ICMP type 3 code 4 (fragmentation needed) with next-hop MTU "+mtu+". Path MTU discovery on the host then lowers its packet size. TCP rarely gets here: ip tcp adjust-mss "+S.tunnel.mss+" already lowered the MSS in the SYN.",
        [["Size",size+" bytes, DF"],["ip mtu",String(mtu)],["ICMP","type 3 code 4 to "+src.ip+", next-hop MTU "+mtu]],{drop:true});
      outcome="unreachable"; return result();
    }
    const z=espSize(cfg.crypto.transform,cfg.crypto.mode,gl+wire);
    add(S.id,"encap","GRE","GRE to "+peer.nbma.ip,"Tunnel0 is multipoint GRE: one interface, a destination per packet taken from NHRP. "+S.name+" adds a "+gl+"-byte GRE header (protocol type 0x0800"+(gl===8?", key "+S.tunnel.key:"")+") and a delivery IP header with the NBMA addresses, "+S.nbma.ip+" → "+peer.nbma.ip+" (protocol 47), sourced from "+S.nbma.interface+
      (S.nbma.vrf?" and routed in front-door VRF "+S.nbma.vrf:"")+". Not the tunnel addresses: those are only inside."+(c.frag?" The packet is "+size+" bytes without DF, more than ip mtu "+mtu+": IOS XE fragments it before GRE, into "+c.frag.count+" fragments; the twin follows the first ("+c.frag.first+" bytes, MF set). The destination host reassembles them.":""),
      [["Tunnel","Tunnel0 · gre multipoint"+(gl===8?" · key "+S.tunnel.key:"")],["Delivery header",S.nbma.ip+" → "+peer.nbma.ip+", protocol 47"],["Length","20 + "+gl+" + "+wire+" = "+(20+gl+wire)],
        ["ip mtu",c.frag?mtu+" < "+size+": fragmented before GRE ("+c.frag.count+" fragments)":wire+" ≤ "+mtu+": fits"],...(protocol==="TCP"?[["TCP MSS","SYNs through Tunnel0 rewritten to "+S.tunnel.mss+" = "+mtu+" − 20 − 20 (ip tcp adjust-mss), so the hosts send at most "+mtu+"-byte packets"]]:[])]);

    // ---- IPsec: tunnel protection ----
    const t=index.transports.get(S.nbma.transport), under=S.nbma.mtu??1500, cy=ciphers[cfg.crypto.transform];
    c.spiOut=spi(S.id,peer.id);
    const ikeText=cfg.crypto.ikev2.proposal+" · prf "+cfg.crypto.ikev2.prf+" · group "+cfg.crypto.ikev2.group;
    add(S.id,"crypto","IPsec","Encrypt: ESP to "+peer.nbma.ip,"tunnel protection ipsec profile DMVPN encrypts every GRE packet Tunnel0 sends, to every peer: no crypto ACL, the profile protects GRE between the two NBMA addresses. "+
      (nhrp.kind==="shortcut"||nhrp.kind==="resolved"?"This is the spoke-to-spoke SA, negotiated when the resolution ran. ":"")+
      "ESP ("+cy.name+", "+cfg.crypto.mode+" mode) is inserted "+(cfg.crypto.mode==="transport"?"between the delivery header and GRE, and the outer protocol becomes 50.":"after a new outer header; the delivery header goes inside ESP with GRE.")+
      " The NHRP messages and the EIGRP hellos ride the same way, which is why an IKEv2 failure removes the routes.",
      [["Peer",peer.name+" "+peer.nbma.ip],["Transform",cfg.crypto.transform+", mode "+cfg.crypto.mode],["SPI",c.spiOut+" (≈)"],
        ["ESP","8 + IV "+z.iv+" + "+z.payload+" + pad "+z.pad+" + 2 + ICV "+z.icv+" = "+z.esp],
        ["Outer","20 + "+z.esp+" = "+z.outer+(z.outer<=under?" ≤ "+under+" underlay MTU: no fragmentation after encryption":" > "+under+" underlay MTU: the encrypted packet would be fragmented (not walked)")],["IKEv2",ikeText]]);
    add(t.id,"transit",t.name,"Across the "+t.name,"The ESP packet crosses the "+t.name+" from "+S.nbma.ip+" to "+peer.nbma.ip+" like any other: the provider sees two NBMA addresses and protocol 50. NAT traversal (UDP 4500, +8 bytes) is not used: no NAT between the routers.",
      [["Outer",S.nbma.ip+" → "+peer.nbma.ip],["Protocol","50 (ESP)"],["Underlay",t.name+(S.nbma.vrf?" (vrf "+S.nbma.vrf+")":"")]]);

    // ---- Via the hub ----
    let last=S, hopped=false;
    if (peer.id===hub.id&&D.id!==hub.id) {
      c.spiIn=spi(S.id,hub.id);
      add(hub.id,"hub-decrypt","Decrypt",hub.name+" decrypts",hub.name+" matches the SPI to its SA with "+S.name+", checks the ICV and removes ESP: a GRE packet again, "+S.nbma.ip+" → "+hub.nbma.ip+", protocol 47, 20 + "+gl+" + "+wire+" = "+(20+gl+wire)+" bytes.",
        [["SA",S.name+" "+S.nbma.ip],["SPI",c.spiIn+" (≈)"],["Length",z.outer+" → "+(20+gl+wire)]]);
      if (!hubRoute||hubRoute.iface==="Null0") {
        const iso=[...design.isolated].map((id)=>index.routers.get(id)).find((r)=>lansOf(cfg,r.id).some((l)=>l.id===dLan.id));
        return stop(hub.id,"Hub route","No route to "+dst.ip+" on "+hub.name+(hubRoute?": via Null0":""),(iso?cause(iso)+" ":"")+hub.name+" removes GRE and looks up "+dst.ip+": "+(hubRoute?routeText(hubRoute)+". The summary's discard route is the longest match left: "+dLan.prefix+" is missing because "+D.name+" is not an EIGRP neighbor. The packet is dropped.":"no route. The packet is dropped."),
          [["Route",hubRoute?routeText(hubRoute):"none"],...(iso?[[iso.name,F.ike.has(iso.id)?"IKEv2 down, not registered":"not registered (NHRP authentication)"]]:[])],iso?causeCheck(iso,hub.name):undefined);
      }
      c.hubRoute=hubRoute;
      c.redirect=design.redirect&&s2s;
      const badge=s2s&&design.shortcut&&blocked(S.id,D.id)?{text:"no shortcut",tone:"deny"}:c.redirect?{text:"NHRP redirect → "+S.name,tone:"rewrite"}:nhrp.kind==="miss"?{text:"resolving "+nh,tone:"rewrite"}:undefined;
      add(hub.id,"hub","Hub route",hub.name+" routes to "+D.name,hub.name+" removes GRE and routes the inner packet: "+routeText(hubRoute)+", learned from "+D.name+", and its NHRP entry for "+hubRoute.nh+" (from "+D.name+"'s registration) gives NBMA "+D.nbma.ip+". The inner TTL drops once more. "+
        (c.redirect?"The packet came in on Tunnel0 and leaves on Tunnel0, the same NHRP network (network-id "+hub.nhrp.networkId+"): ip nhrp redirect makes "+hub.name+" send an NHRP redirect (traffic indication) to "+S.name+", naming "+src.ip+" → "+dst.ip+". The packet itself is still forwarded, not dropped."+(design.shortcut&&shortcutWhy?" No shortcut follows: "+shortcutWhy+", so traffic stays on the hub.":"")
          :nhrp.kind==="miss"?"Phase 2 has no redirect: "+S.name+" itself is resolving "+nh+" (its resolution request is forwarded by "+hub.name+" to "+D.name+"); until the reply arrives the packets go through the hub."+(blocked(S.id,D.id)?" The reply needs IKEv2 between the spokes, which is blocked: no shortcut, ever.":"")
          :design.phase===2?"Phase 2 has no redirect, and with the summary the spoke's next hop is the hub: every packet between the spokes goes through "+hub.name+".":"No redirect: "+hub.name+" has no ip nhrp redirect."),
        [["Route",routeText(hubRoute)],["NBMA",hubRoute.nh+" → "+D.nbma.ip],["Inner TTL","63 → 62 (≈)"],["In → out","Tunnel0 → Tunnel0"],["NHRP redirect",c.redirect?"sent to "+S.name+" ("+S.tunnel.ip+")":"no"]],badge?{badge}:undefined);
      c.spiHub=spi(hub.id,D.id);
      const z2=espSize(cfg.crypto.transform,cfg.crypto.mode,(hub.tunnel.key!==undefined?8:4)+wire);
      add(hub.id,"hub-encrypt","IPsec","GRE and ESP to "+D.nbma.ip,hub.name+" encapsulates again on its own Tunnel0: GRE, a delivery header "+hub.nbma.ip+" → "+D.nbma.ip+", and ESP with its SA to "+D.name+". The outer addresses change; the inner packet does not.",
        [["Peer",D.name+" "+D.nbma.ip],["SPI",c.spiHub+" (≈)"],["Outer",hub.nbma.ip+" → "+D.nbma.ip+", "+z2.outer+" bytes"]]);
      const t2=index.transports.get(hub.nbma.transport);
      add(t2.id,"transit-2",t2.name,"Across the "+t2.name+" to "+D.name,"The hub's ESP packet crosses the "+t2.name+" from "+hub.nbma.ip+" to "+D.nbma.ip+".",[["Outer",hub.nbma.ip+" → "+D.nbma.ip],["Protocol","50 (ESP)"]],{via:t2.id});
      last=hub; hopped=true;
    }
    c.last=last; c.spiLast=hopped?c.spiHub:c.spiOut;
    const n=hopped?62:63;
    add(D.id,"decrypt","Decrypt","Decrypt on "+D.name,D.name+" matches the SPI to its SA with "+last.name+", checks the ICV and removes ESP: the GRE packet "+last.nbma.ip+" → "+D.nbma.ip+", protocol 47.",
      [["SA",last.name+" "+last.nbma.ip],["SPI",c.spiLast+" (≈)"]]);
    add(D.id,"decap","GRE","Remove GRE, route to "+dLan.interface,D.name+" removes the delivery header and GRE on Tunnel0 and looks up "+dst.ip+": C "+dLan.prefix+" is directly connected on "+dLan.interface+". Forwarding it drops the inner TTL once more.",
      [["Route","C "+dLan.prefix+" is directly connected, "+dLan.interface],["Inner TTL",n+" → "+(n-1)+" (≈)"]]);
    add(D.id,"deliver","Deliver","Delivered to "+dst.name,D.name+" resolves "+dst.ip+" with ARP on "+dLan.interface+" and sends the frame to "+dst.name+"."+(c.frag?" The other fragments follow the same path; "+dst.name+" reassembles the "+size+"-byte packet.":""),[["Destination",dst.ip],["Interface",dLan.interface]]);
    return result();
  }

  return {trace,lib:{rib,espSize,designFor,packetsFor,checkFor,faults,lpm,routeText}};
})();

if (typeof module!=="undefined") module.exports=DmvpnLab;
