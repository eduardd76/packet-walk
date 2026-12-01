"use strict";
// Fortinet SD-WAN forwarding model (FortiGate, FortiOS 7.x). trace() is a pure function returning a Packet Walk run.
//
// What it models, on the spoke where the packet enters:
// - SD-WAN rules (services) in order: destination (LAN or prefix), protocol and port. The matched rule's strategy picks
//   one member: manual (first member listed), best quality (lowest link-cost factor), lowest cost (SLA) (cheapest member
//   that meets the SLA), maximize bandwidth (SLA) (every member in SLA). A dead member is removed from the candidates; a
//   rule left with none is skipped. No rule: the implicit rule, the routing table (ECMP over the members).
// - The firewall policy for that egress (dstintf = the SD-WAN zone), first match, implicit deny.
// - IPsec overlay from the member to the hub over the same transport, or Internet breakout with source NAT.
// - ADVPN: spoke → hub → spoke, or the shortcut tunnel straight to the other spoke (flow.shortcut).
const FortisdwanLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix}=Core.net;
  const standby=["SD-WAN rule","Policy","IPsec"];
  const protoNo={TCP:6,UDP:17,ICMP:1};
  const modeName={manual:"Manual",priority:"Best quality",sla:"Lowest cost (SLA)","load-balance":"Maximize bandwidth (SLA)"};
  const factorKey={latency:"latency",jitter:"jitter","packet-loss":"loss"};

  // A member's SLA view: the measured values (flow.slaFail = a member name pushed over the latency threshold for this trace).
  function sla(cfg,hc,m,flow,name) {
    const v={...m.measured};
    const degraded=flow.slaFail===name;
    if (degraded&&hc) v.latency=hc.thresholds.latency+70;
    const ok=!hc||v.latency<=hc.thresholds.latency&&v.jitter<=hc.thresholds.jitter&&v.loss<=hc.thresholds.loss;
    return {...v,ok,degraded};
  }
  const ruleMatches=(cfg,r,dstIp,protocol,dstPort)=>{
    const ip=ipNumber(dstIp);
    const dstOk=(r.dst??[]).some((id)=>inPrefix(parsePrefix(cfg.lans.find((l)=>l.id===id).prefix),ip))||(r.dstAddr??[]).some((p)=>inPrefix(parsePrefix(p),ip));
    return dstOk&&(!r.protocol||r.protocol==="any"||r.protocol===protocol)&&(r.dstPort===undefined||r.dstPort===dstPort);
  };

  // Rule and member: returns {rule, mode, chosen, candidates:[{m, s, usable}], skipped:[rule], noSla}
  function select(cfg,index,site,dstIp,protocol,dstPort,usable,flow,internet) {
    const skipped=[], checked=[];
    for (const r of cfg.rules) {
      checked.push(r);
      if (!ruleMatches(cfg,r,dstIp,protocol,dstPort)) continue;
      const hc=index.healthChecks.get(r.healthCheck);
      const cands=r.members.map((i)=>{const m=index.membersOf.get(site.id).find((x)=>x.interface===i||x.overlay===i);return m&&{m,name:i,zone:m.overlay===i?"overlay":"underlay"};}).filter(Boolean)
        .map((c)=>({...c,s:sla(cfg,hc,c.m,flow,c.name),usable:usable(c.m,c.zone)}));
      const up=cands.filter((c)=>c.usable);
      if (!up.length) { skipped.push(r); continue; }
      let chosen, noSla=false, spread;
      if (r.mode==="manual") chosen=up[0];
      else if (r.mode==="priority") { const k=factorKey[r.linkCostFactor]; chosen=[...up].sort((a,b)=>a.s[k]-b.s[k])[0]; }
      else {
        const inSla=up.filter((c)=>c.s.ok); noSla=!inSla.length;
        const pool=noSla?up:inSla;
        if (r.mode==="sla") chosen=[...pool].sort((a,b)=>a.m.cost-b.m.cost)[0];
        else { spread=pool; chosen=pool[0]; }
      }
      return {rule:r,hc,mode:r.mode,chosen,candidates:cands,skipped,checked,noSla,spread};
    }
    // Implicit rule: the routing table. Equal routes over every usable member (ECMP, source-ip-based by default).
    const zone=internet?"underlay":"overlay";
    const cands=index.membersOf.get(site.id).map((m)=>({m,name:zone==="overlay"?m.overlay:m.interface,zone,s:{...m.measured,ok:true},usable:usable(m,zone)}));
    const up=cands.filter((c)=>c.usable);
    return {rule:null,mode:"implicit",chosen:up[0],candidates:cands,skipped,checked,spread:up};
  }

  function decidePolicy(cfg,lan,flow,zone) {
    for (const p of cfg.policies) {
      const src=[lan.interface,"any"].includes(p.srcintf), dst=[zone,"any"].includes(p.dstintf);
      if (src&&dst&&(!p.protocol||p.protocol==="any"||p.protocol===flow.protocol)&&(p.dstPort===undefined||p.dstPort===flow.dstPort)) return p;
    }
    return null;
  }

  function checkFor(s,c) {
    const on=c.nodes[s.at]?.label??s.at;
    const ck=(cmd,why,approx=false,where=on)=>({on:where,cmd,why,approx});
    const pn=protoNo[c.protocol]??0;
    switch (s.id) {
      case "ingress": return ck("diagnose debug flow filter addr "+c.dstIp+" ; diagnose debug enable ; diagnose debug flow trace start 10","\"received a packet(proto="+pn+", "+c.srcIp+":"+c.srcPort+"->"+c.dstIp+":"+c.dstPort+") from "+c.lan.interface+".\"",true);
      case "rule": return c.sel.rule?ck("diagnose sys sdwan service4 "+c.sel.rule.id,"(7.2+; 7.0: diagnose sys sdwan service "+c.sel.rule.id+") Service("+c.sel.rule.id+"): the members in their current order, the first is selected; the hit counter of "+c.sel.rule.name+" grows",true)
        :ck("diagnose sys sdwan service4","no rule lists "+c.dstIp+" for "+c.protocol+"/"+c.dstPort+", so the implicit rule (routing table) applies",true);
      case "member": return c.sel.hc?ck("diagnose sys sdwan health-check status "+c.sel.hc.name,"per member: state alive/dead, latency, jitter, packet-loss and sla_map (0x1 = in SLA)",true)
        :c.sel.mode==="implicit"?ck("get router info routing-table all","the route to "+c.dstIp+" with one next hop per member (ECMP)"):ck("diagnose sys sdwan member","the members, their seq-num, interface, gateway and cost");
      case "policy": return ck("diagnose firewall iprope lookup "+c.srcIp+" "+c.srcPort+" "+c.dstIp+" "+c.dstPort+" "+pn+" "+c.lan.interface,"\"matches policy id: "+(c.policy?.id??0)+"\"",true);
      case "nat": return ck("diagnose sys session list","the session shows hook=post dir=org act=snat "+c.srcIp+":"+c.srcPort+"->"+c.dstIp+":"+c.dstPort+"("+c.member.ip+":<port>)",true);
      case "encap": return ck("diagnose vpn tunnel list name "+c.tunnel,"the tunnel's SAs, with enc/dec packet counters going up");
      case "transit": if (!c.overlay) return ck("diagnose sniffer packet "+c.member.interface+" 'host "+c.dstIp+"' 4","packets leave "+c.member.interface+" from "+c.member.ip+" to "+c.dstIp);
      // falls through
      case "transit-2": return ck("diagnose vpn tunnel list name "+(s.id==="transit-2"?c.hubTunnel:c.tunnel),"the outer addresses of the tunnel are the member addresses",false,on);
      case "hub": return ck("get router info routing-table all","on "+c.hub.name+": "+c.dstIp+" via "+c.hubTunnel+" (the spoke's overlay); with ADVPN the hub also sends a shortcut offer");
      case "decap": return ck("get router info routing-table all","the connected route "+(c.dstLan?.prefix??"")+" on "+(c.dstLan?.interface??""));
      case "deliver": return ck("diagnose sys session list","a session for "+c.srcIp+" → "+c.dstIp+":"+c.dstPort,true);
      default: return ck("diagnose debug flow trace start 10","the flow trace shows where the packet stops",true);
    }
  }

  function packetsFor(steps,c) {
    const orig="Original packet", ovl="IPsec · Fortinet overlay";
    const l4=c.protocol==="ICMP"?{id:"l4",name:"ICMP",group:orig,fields:[["type","echo request"]]}:{id:"l4",name:c.protocol,group:orig,fields:[["ports",c.srcPort+" → "+c.dstPort]]};
    const arrival=[{id:"ip",name:"IP",group:orig,fields:[["src",c.srcIp],["dst",c.dstIp]]},l4];
    const outer=(a,b,st)=>[{id:"outer-ip",name:"Outer IP",group:ovl,fields:[["src",a],["dst",b]]},{id:"esp",name:"ESP",group:ovl,fields:[["SPI · seq","in clear"]],desc:["SPI · seq"],enc:true},...st.filter((l)=>l.group!==ovl)];
    return Xray.walk(steps,arrival,(s,stack)=>({
      rule:()=>({read:{ip:["dst"],l4:c.protocol==="ICMP"?["type"]:["ports"]}}),
      policy:()=>({read:{ip:["src","dst"]}}),
      nat:()=>({stack:stack.map((l)=>l.id==="ip"?{...l,fields:[["src",c.member.ip],["dst",c.dstIp]]}:l)}),
      encap:()=>({stack:outer(c.member.ip,c.peer.ip,stack)}),
      hub:()=>({stack:outer(c.hubOut.ip,c.dstMember.ip,stack),read:{ip:["dst"]}}),
      transit:()=>c.overlay?{read:{"outer-ip":["dst"]}}:{read:{ip:["dst"]}},"transit-2":()=>({read:{"outer-ip":["dst"]}}),
      decap:()=>({stack:stack.filter((l)=>l.group!==ovl),read:{ip:["dst"]}}),
    })[s.id]?.());
  }

  function trace(cfg,index,flow) {
    const {protocol="TCP",dstPort=443,unavailableSpine:down}=flow, srcPort=flow.srcPort??51000;
    const src=index.endpoints.get(flow.source), dst=index.endpoints.get(flow.destination);
    if (!src||src.internet) throw new Error("The source must be a host on a site LAN.");
    const lan=index.lans.get(src.lan), site=index.sites.get(lan.site), hub=index.hub;
    const dstLan=dst.internet?null:index.lans.get(dst.lan), dstSite=dstLan?index.sites.get(dstLan.site):null;
    const isDown=(m)=>m.transport===down||m.id===down||m.site===down;
    const peerOn=(siteId,t)=>index.membersOf.get(siteId).find((m)=>m.transport===t);
    const toSpoke=dstSite&&dstSite.role==="spoke"&&dstSite.id!==site.id;
    const shortcut=Boolean(flow.shortcut)&&toSpoke;
    const transportOf=(id)=>index.transports.get(id);
    // A member can carry this packet when it is alive and so is the far end of its tunnel (or, for the Internet, it is an Internet transport).
    const usable=(m,zone)=>{
      if (isDown(m)) return false;
      if (dst.internet) return zone==="underlay"&&transportOf(m.transport).internet;
      if (zone!=="overlay") return false;
      const p=peerOn(shortcut?dstSite.id:hub.id,m.transport);
      return Boolean(p)&&!isDown(p);
    };
    const sel=site.id===down||!dstSite&&!dst.internet||dstSite?.id===site.id?null:select(cfg,index,site,dst.ip,protocol,dstPort,usable,flow,dst.internet);
    const member=sel?.chosen?.m;
    const peer=member&&!dst.internet?peerOn(shortcut?dstSite.id:hub.id,member.transport):null;
    // Via the hub to another spoke: the hub's tunnel toward it (same transport first).
    let hubOut=null, dstMember=null;
    if (member&&toSpoke&&!shortcut) {
      const order=[member.transport,...cfg.transports.map(({id})=>id).filter((t)=>t!==member.transport)];
      const t=order.find((t)=>{const h=peerOn(hub.id,t), d=peerOn(dstSite.id,t);return h&&d&&!isDown(h)&&!isDown(d);});
      if (t) { hubOut=peerOn(hub.id,t); dstMember=peerOn(dstSite.id,t); }
    }
    if (shortcut&&member) dstMember=peer;
    const policy=member?decidePolicy(cfg,lan,{protocol,dstPort},sel.chosen.zone):null;

    // ---- Nodes and links ----
    const focus=[site.id,hub.id,...(dstSite?[dstSite.id]:[])];
    const plan=Core.layout.fabric(cfg.sites.map(({id})=>id),cfg.transports.map(({id})=>id),[...new Set(focus)]), xyz=plan.xyz;
    const nodes={};
    for (const s of cfg.sites) nodes[s.id]={type:"FortiGate",label:s.name,tag:s.role,xyz:xyz[s.id],...(plan.compact.has(s.id)?{compact:true}:{pipeline:true,standby})};
    for (const t of cfg.transports) nodes[t.id]={type:"Transport",label:t.name,xyz:xyz[t.id]};
    nodes.web={type:"Endpoint",label:src.name,port:lan.interface+" · "+lan.prefix,xyz:[xyz[site.id][0],0,3.5]};
    const inetT=cfg.transports.find((t)=>t.internet)?.id??cfg.transports[0].id;
    nodes.app=dst.internet?{type:"Endpoint",label:dst.name+" · "+dst.ip,shape:"cloud",xyz:[xyz[inetT][0]+2.4,xyz[inetT][1],xyz[inetT][2]]}
      :{type:"Endpoint",label:dst.name,port:dstLan.interface+" · "+dstLan.prefix,xyz:[xyz[dstSite.id][0]+(dstSite.id===site.id?1.5:0),0,3.5]};
    const links=[["web",site.id],dst.internet?["app",inetT]:["app",dstSite.id],
      ...cfg.members.map((m)=>isDown(m)&&m.site!==down&&m.transport!==down?[m.site,m.transport,{kind:"down",label:m.interface+" down"}]:[m.site,m.transport])];

    // ---- Steps ----
    const steps=[];
    const add=(at,id,label,title,detail,facts,extra)=>steps.push({id,label,title,at,detail,facts,...extra});
    const tunnelName=member?(shortcut?member.overlay+"_0":member.overlay):undefined;
    const hubTunnel=dstMember&&!shortcut?index.membersOf.get(hub.id).find((m)=>m===hubOut)?.overlay+"_"+cfg.sites.filter((x)=>x.role==="spoke").indexOf(dstSite):undefined; // dial-up instance (illustrative index)
    let outcome="deliver", stopText;
    const result=()=>{
      const ctx={nodes,srcIp:src.ip,dstIp:dst.ip,srcPort,dstPort,protocol,lan,dstLan,sel:sel??{mode:"implicit"},member,peer,policy,hub,tunnel:tunnelName,hubTunnel,overlay:Boolean(peer),hubOut,dstMember};
      for (const s of steps) s.check=checkFor(s,ctx);
      const packet=packetsFor(steps,ctx);
      const transit=steps.find((s)=>s.id==="transit");
      return {nodes,links,steps,outcome,spine:transit?.at,unavailableSpine:nodes[down]?down:undefined,local:false,protocol,dstPort,srcPort,
        source:src,destination:dst,host:dst.name,packet,...(stopText?{stopText}:{})};
    };
    const stop=(at,title,detail,facts,o="unreachable")=>{ add(at,"stop","Stop",title,detail,facts); outcome=o; stopText=title; return result(); };

    add(site.id,"ingress","LAN","Receive on the LAN",src.name+" ("+src.ip+") sends "+protocol+(protocol==="ICMP"?"":"/"+dstPort)+" to "+dst.name+" ("+dst.ip+"). It arrives on "+site.name+" "+lan.interface+
      ". A FortiGate first looks for an existing session; this is a new one, so it decides the route (SD-WAN rules), then the firewall policy, then creates the session.",
      [["Interface",lan.interface],["Source",src.ip],["Destination",dst.ip]]);
    if (site.id===down) return stop(site.id,site.name+" is down","The FortiGate is unavailable, so nothing at this site is forwarded.",[["FortiGate",site.name+" · down"]]);
    if (!sel) return stop(site.id,"Same site: not SD-WAN","Both hosts sit behind "+site.name+": the packet is routed between two local interfaces and never reaches the SD-WAN zone. This twin models traffic that leaves through SD-WAN.",[["Destination",dst.ip]],"unsupported");

    const r=sel.rule;
    const ruleFacts=[["Rule",r?r.id+" "+r.name:"implicit"],["Checked",sel.checked.map((x)=>x.id+" "+x.name).join(", ")||"no rules"]];
    if (sel.skipped.length) ruleFacts.push(["Skipped",sel.skipped.map((x)=>x.id+" "+x.name+" (no member alive)").join(", ")]);
    add(site.id,"rule","SD-WAN rule",r?"Match SD-WAN rule "+r.id+" ("+r.name+")":"No rule matches: implicit rule",
      (r?"SD-WAN rules (config service) are checked top-down, like policies: the first one whose destination, protocol and port match the packet wins. Rule "+r.id+" "+r.name+" matches "+
        (r.dst?.length?"destination "+r.dst.map((id)=>index.lans.get(id).prefix).join(", "):"destination "+(r.dstAddr??[]).join(", "))+(r.protocol?" "+r.protocol:"")+(r.dstPort?"/"+r.dstPort:"")+" and uses strategy "+modeName[r.mode]+"."
        :"No rule lists this destination, protocol and port, so the implicit rule (shown as sd-wan in the GUI) applies: the FortiGate follows its routing table, with equal-cost routes over the SD-WAN members.")+
      (sel.skipped.length?" Rule "+sel.skipped.map((x)=>x.id).join(", ")+" matched too, but none of its members is alive, so FortiOS skips it and keeps looking.":""),ruleFacts);

    const hc=sel.hc;
    const desc=(c)=>!c.usable?(isDown(c.m)?(c.zone==="overlay"?"dead ("+c.m.interface+" down, health check fails)":"down"):"no tunnel to the far end"):
      "latency "+c.s.latency+" ms · jitter "+c.s.jitter+" ms · loss "+c.s.loss+" % · cost "+c.m.cost+(hc?(c.s.ok?" · in SLA":" · out of SLA")+(c.s.degraded?" (degraded for this trace)":""):"");
    const strategy=sel.mode==="implicit"?"Implicit rule: routing table (ECMP, source-ip-based)":sel.mode==="priority"?"Best quality ("+r.linkCostFactor+")":modeName[sel.mode];
    if (!member) return stop(site.id,"No SD-WAN member can reach "+dst.ip,"Every member that could carry this packet is dead or has no tunnel to the far end, so the routes through them are gone and no SD-WAN route is left.",
      [["Strategy",strategy],...sel.candidates.map((c)=>[c.name,desc(c)])]);
    const how={manual:"Manual: the first member listed in the rule that is alive.",
      priority:"Best quality: the alive member with the lowest "+r?.linkCostFactor+" measured by "+hc?.name+"; it switches only when another member is better by more than link-cost-threshold (default 10 %).",
      sla:sel.noSla?"Lowest cost (SLA): no alive member meets "+hc?.name+"; 7.x keeps the rule and orders the out-of-SLA members by cost (≈, verify on your release).":"Lowest cost (SLA): among the members that meet "+hc?.name+", the one with the lowest cost (equal cost: the rule's set tie-break {zone|cfg-order|fib-best-match|input-device}).",
      "load-balance":"Maximize bandwidth (SLA): sessions are spread over every member in SLA; the twin shows the first.",
      implicit:"The routing table has one route per member (same distance and priority), so sessions are spread by source IP; the twin shows the first member by seq-num (the order is not guaranteed; inside a rule, set tie-break {zone|cfg-order|fib-best-match|input-device} decides between equals)."}[sel.mode];
    const over=(c)=>c.zone==="overlay"?c.name+" (over "+c.m.interface+", "+transportOf(c.m.transport).name+")":c.name+" (underlay, "+transportOf(c.m.transport).name+")";
    add(site.id,"member","Member",over(sel.chosen)+" is chosen",how+(hc?" "+hc.name+" probes "+hc.server+" ("+hc.protocol+") with thresholds latency "+hc.thresholds.latency+" ms, jitter "+hc.thresholds.jitter+" ms, loss "+hc.thresholds.loss+" %.":""),
      [["Strategy",strategy],...sel.candidates.map((c)=>[c.name,desc(c)]),["Chosen",over(sel.chosen)]]);

    const accept=policy?.action==="accept";
    add(site.id,"policy","Policy",policy?"Firewall policy "+policy.id+" "+(accept?"accepts":"denies"):"Implicit deny",
      "With the egress member known ("+sel.chosen.name+", in SD-WAN zone "+sel.chosen.zone+"), the FortiGate looks up the firewall policy from "+lan.interface+" to that zone, top-down, first match. "+
      (policy?"Policy "+policy.id+" ("+policy.name+") matches: "+policy.action+".":"No policy matches, so the implicit deny (policy 0) drops it."),
      [["Policy",policy?policy.id+" "+policy.name:"0 implicit deny"],["srcintf → dstintf",lan.interface+" → "+sel.chosen.zone],["Action",policy?.action??"deny"]],accept?undefined:{drop:true});
    if (!accept) { outcome="deny"; return result(); }

    const t=member.transport;
    if (dst.internet) {
      add(site.id,"nat","SNAT","Source NAT to "+member.interface,"Direct Internet breakout: the packet leaves through "+member.interface+" without a tunnel, and policy "+policy.id+" ("+policy.name+", nat enable) rewrites the source to the interface address "+member.ip+" (port translation as needed).",
        [["Source",src.ip+" → "+member.ip],["Egress",member.interface],["Policy",policy.id+" "+policy.name]]);
      add(t,"transit","Internet","Across "+transportOf(t).name,"The packet crosses the "+transportOf(t).name+" underlay in clear (the application's own TLS protects it).",[["Transport",transportOf(t).name]]);
      add(t,"deliver","Deliver","Delivered to "+dst.name,dst.name+" ("+dst.ip+") receives the packet from "+member.ip+". The reply comes back to the same address and matches the session.",[["Destination",dst.ip]]);
      return result();
    }
    add(site.id,"encap","IPsec",(shortcut?"Encrypt into shortcut ":"Encrypt into ")+tunnelName,
      (shortcut?"An ADVPN shortcut is up: after the first packets went through the hub, the hub sent a shortcut offer, "+site.name+" a shortcut query, and the two spokes built "+tunnelName+" straight between "+member.ip+" and "+peer.ip+". The BGP route to "+dstLan.prefix+" keeps "+dstSite.name+"'s overlay address as next hop (the hub reflects it unchanged); with the shortcut up, that next hop resolves through "+tunnelName+" instead of the hub. "
        :"The route for "+dst.ip+" points into the overlay "+tunnelName+", an IPsec tunnel from "+member.interface+" ("+member.ip+") to "+hub.name+" ("+peer.ip+"). ")+"ESP encrypts the original packet; the outer header carries the member addresses.",
      [["Tunnel",tunnelName],["Outer",member.ip+" → "+peer.ip]]);
    add(t,"transit",transportOf(t).name,"Across "+transportOf(t).name,"The ESP packet crosses the "+transportOf(t).name+" underlay between "+member.ip+" and "+peer.ip+". NAT traversal (UDP 4500) is not modelled.",[["Transport",transportOf(t).name]]);
    if (toSpoke&&!shortcut) {
      if (!hubOut) return stop(hub.id,"No tunnel from "+hub.name+" to "+dstSite.name,"The hub has no tunnel to "+dstSite.name+" that is alive.",[["Destination",dstLan.prefix]]);
      add(hub.id,"hub","Hub route",hub.name+" routes to "+dstSite.name,hub.name+" decrypts, looks up "+dst.ip+" (learned by BGP from "+dstSite.name+" over the overlay) and encrypts it again into "+hubTunnel+" toward "+dstMember.ip+
        ". Because both spokes are on the same ADVPN, the hub also sends "+site.name+" a shortcut offer: the next packets can go straight (try the shortcut option).",
        [["Route",dstLan.prefix+" via "+hubTunnel],["Outer",hubOut.ip+" → "+dstMember.ip],["ADVPN","shortcut offer sent"]]);
      add(hubOut.transport,"transit-2",transportOf(hubOut.transport).name,"Across "+transportOf(hubOut.transport).name+" to "+dstSite.name,"The hub's ESP packet crosses the underlay to "+dstSite.name+".",[["Transport",transportOf(hubOut.transport).name]],{via:hubOut.transport});
    }
    const lastSite=dstSite;
    add(lastSite.id,"decap","Decrypt","Decrypt on "+lastSite.name,lastSite.name+" decrypts the ESP packet and looks up "+dst.ip+": the connected route "+dstLan.prefix+" on "+dstLan.interface+".",[["Route",dstLan.prefix+" connected"],["Interface",dstLan.interface]]);
    add(lastSite.id,"deliver","Deliver","Delivered to "+dst.name,lastSite.name+" checks its own policy (from the overlay to the LAN, assumed to accept) and forwards the packet to "+dst.name+" ("+dst.ip+").",[["Destination",dst.ip]]);
    return result();
  }

  return {trace,select,sla,checkFor};
})();

if (typeof module!=="undefined") module.exports=FortisdwanLab;
