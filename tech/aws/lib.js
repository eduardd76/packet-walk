"use strict";
// AWS decisions: the only place where routes, filters and MTUs are decided. Every function is pure and cites its rule (R1–R30 in
// docs/design/specs/2026-12-02-aws-hybrid-vpc-design.md). ctx = {advertise, faults}: advertise is the seam's list of what on-prem
// advertises ([{prefix, path:"vif:<id>"|"vpn:<id>", asPath}]), faults what is down (faults(flow.unavailableSpine)).
const AwsLib = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const {ipNumber,parsePrefix,inPrefix}=Core.net;
  const covers=(cidr,ip)=>{const p=parsePrefix(cidr),n=ipNumber(ip);return Boolean(p)&&n!==null&&inPrefix(p,n);};
  const len=(cidr)=>parsePrefix(cidr).length;

  // flow.unavailableSpine: "dx:<connection>" (the connection and every VIF on it), "tunnel:<vpn>/<1|2>", or several joined by "+".
  function faults(down) {
    const f={dx:new Set(),tunnels:new Set()};
    for (const part of String(down??"").split("+")) {
      const m=/^(dx|tunnel):(.+)$/.exec(part);
      if (m?.[1]==="dx") f.dx.add(m[2]); else if (m) f.tunnels.add(m[2]);
    }
    return f;
  }
  const F=(ctx)=>ctx?.faults??faults();
  const vifUp=(index,vifId,fl)=>{const v=index.vifs.get(vifId);return Boolean(v)&&!fl.dx.has(v.connection);};
  // The tunnel AWS and the CGW use: the first one up (both up: Tunnel 1, ≈ 13); null when both are down.
  const activeTunnel=(cfg,index,vpnId,fl)=>[1,2].find((n)=>!fl.tunnels.has(vpnId+"/"+n))??null;
  // Is an advertised path usable: its VIF's connection is up, or its VPN has a tunnel up.
  const pathUp=(cfg,index,path,fl)=>{
    const [kind,id]=path.split(":");
    return kind==="vif"?vifUp(index,id,fl):activeTunnel(cfg,index,id,fl)!==null;
  };

  // ---- VGW: the on-prem routes it holds, by source (R1: DX BGP, then VPN static, then VPN BGP) ----
  const SOURCES=["dx","vpn-static","vpn-bgp"];
  const sourceName={dx:"Direct Connect BGP","vpn-static":"VPN static","vpn-bgp":"VPN BGP"};
  function vgwRoutes(cfg,index,vgwId,ctx) {
    const fl=F(ctx), out=[];
    const vifs=cfg.dx.vifs.filter((v)=>index.dxgws.get(v.dxgw)?.associations.some((a)=>a.to===vgwId));
    for (const v of vifs) if (vifUp(index,v.id,fl)) for (const a of ctx.advertise) if (a.path==="vif:"+v.id) out.push({prefix:a.prefix,path:a.path,source:"dx"});
    for (const c of cfg.vpn.connections.filter((c)=>c.attach.vgw===vgwId)) {
      if (activeTunnel(cfg,index,c.id,fl)===null) continue;
      if (c.routing==="static") for (const p of c.staticRoutes) out.push({prefix:p,path:"vpn:"+c.id,source:"vpn-static"});
      else for (const a of ctx.advertise) if (a.path==="vpn:"+c.id) out.push({prefix:a.prefix,path:a.path,source:"vpn-bgp"});
    }
    return out;
  }
  const bySource=(a,b)=>len(b.prefix)-len(a.prefix)||SOURCES.indexOf(a.source)-SOURCES.indexOf(b.source);
  function vgwSelect(cfg,index,vgwId,dst,ctx) {
    const candidates=vgwRoutes(cfg,index,vgwId,ctx).filter((r)=>covers(r.prefix,dst)).sort(bySource), route=candidates[0]??null;
    const why=!route?"The VGW holds no route for "+dst+".":candidates.length===1?"Only "+sourceName[route.source]+" offers "+route.prefix+".":
      candidates.some((c)=>len(c.prefix)!==len(route.prefix))?"Longest prefix first: "+route.prefix+" ("+sourceName[route.source]+").":
      "Same prefix from several sources: Direct Connect BGP, then VPN static, then VPN BGP (R1). "+sourceName[route.source]+" wins.";
    return {path:route?.path??null,route,candidates,why};
  }

  // ---- VPC route table (R1, R2) ----
  // [{prefix, target, origin:"local"|"static"|"prefix-list"|"propagated", source?}]
  function routesOf(cfg,index,rtbId,ctx) {
    const rt=index.routeTables.get(rtbId), vpc=index.vpcs.get(rt.vpc);
    const out=[{prefix:vpc.cidr,target:"local",origin:"local"}];
    for (const r of rt.routes) out.push(r.prefixList?{prefixList:r.prefixList,target:r.target,origin:"prefix-list"}:{prefix:r.prefix,target:r.target,origin:"static"});
    // Propagated routes: one per source; the route table lists the prefix once with the VGW as target.
    for (const g of rt.propagate??[]) for (const r of vgwRoutes(cfg,index,g,ctx)) out.push({prefix:r.prefix,target:g,origin:"propagated",source:r.source,path:r.path});
    return out;
  }
  const ORIGINS=["static","prefix-list","propagated"];
  function vpcRoute(cfg,index,rtbId,dst,ctx) {
    const all=routesOf(cfg,index,rtbId,ctx).filter((r)=>r.prefix&&covers(r.prefix,dst));
    const local=all.find((r)=>r.origin==="local");
    const rest=all.filter((r)=>r.origin!=="local").sort((a,b)=>len(b.prefix)-len(a.prefix)||ORIGINS.indexOf(a.origin)-ORIGINS.indexOf(b.origin)||SOURCES.indexOf(a.source)-SOURCES.indexOf(b.source));
    const candidates=[...(local?[local]:[]),...rest];
    if (local) {
      const over=rest.filter((r)=>r.origin==="propagated"&&len(r.prefix)>len(local.prefix));
      return {route:local,candidates,why:"The local route "+local.prefix+" covers "+dst+": traffic for the VPC's own CIDR stays in the VPC."+
        (over.length?" A propagated route that overlaps the local route never wins, even when it is more specific ("+over.map((r)=>r.prefix).join(", ")+", R2).":"")};
    }
    const route=rest[0]??null;
    const tie=route&&rest.filter((r)=>r.prefix===route.prefix);
    const why=!route?"No route for "+dst+": the VPC drops it.":
      rest.some((r)=>len(r.prefix)<len(route.prefix))?"Longest prefix first: "+route.prefix+" (R1).":
      tie.length>1&&tie.some((r)=>r.origin!==route.origin)?"Same prefix, several origins: static beats prefix list beats propagated (R1).":
      tie.length>1?"Same prefix, propagated from several sources: Direct Connect BGP, then VPN static, then VPN BGP (R1).":"The only route for "+dst+" is "+route.prefix+".";
    return {route,candidates,why};
  }

  // ---- TGW route table (R3, R4) ----
  // R3: static, system (1:1 NAT), prefix list, VPC-, DXGW-, Connect-, VPN-over-DX-, then VPN-propagated.
  const RANK={static:1,system:2,"prefix-list":3,vpc:4,dxgw:5,connect:6,"vpn-dx":7,vpn:8};
  const ORDER="static, then system (1:1 NAT), then prefix list, then VPC-propagated, then Direct Connect gateway-propagated, then Connect, then VPN over Direct Connect, then Site-to-Site VPN";
  const BGP="Within the same attachment type, BGP decides: shorter AS path, then lower MED (default MED 0 on Direct Connect, 100 on VPN and Connect).";
  const typeName={static:"static","prefix-list":"prefix list",dxgw:"Direct Connect gateway",vpn:"Site-to-Site VPN",vpc:"VPC"};
  function tgwRoutes(cfg,index,rtId,ctx) {
    const fl=F(ctx), tgw=index.tgwOf.get(rtId), rt=index.tgwRts.get(rtId), out=[];
    for (const s of rt.static) out.push(s.blackhole?{prefix:s.prefix,attachment:null,type:"static",origin:"static",rank:1,blackhole:true}:
      {prefix:s.prefix,attachment:s.attachment,type:"static",origin:"static",rank:1});
    for (const p of rt.prefixLists??[]) out.push({prefix:p.prefix,attachment:p.attachment,type:"prefix-list",origin:"prefix-list",rank:3});
    for (const a of tgw.attachments.filter((a)=>(a.propagateTo??[]).includes(rtId))) {
      const add=(prefix)=>out.push({prefix,attachment:a.id,type:a.type,origin:"propagated",rank:RANK[a.type]});
      if (a.type==="vpc") add(index.vpcs.get(a.resource).cidr);
      else if (a.type==="dxgw") { for (const x of ctx.advertise) if (x.path.startsWith("vif:")&&index.vifs.get(x.path.slice(4))?.dxgw===a.resource&&vifUp(index,x.path.slice(4),fl)) add(x.prefix); }
      else { const c=index.vpns.get(a.resource);
        if (activeTunnel(cfg,index,c.id,fl)!==null) for (const p of c.routing==="static"?c.staticRoutes:ctx.advertise.filter((x)=>x.path==="vpn:"+c.id).map((x)=>x.prefix)) add(p); }
    }
    return out;
  }
  function tgwRoute(cfg,index,rtId,dst,ctx) {
    const candidates=tgwRoutes(cfg,index,rtId,ctx).filter((r)=>covers(r.prefix,dst)).sort((a,b)=>len(b.prefix)-len(a.prefix)||a.rank-b.rank);
    const route=candidates[0]??null, same=route?candidates.filter((c)=>c.prefix===route.prefix):[];
    const why=!route?"No route for "+dst+" in "+index.tgwRts.get(rtId).name+": the TGW drops it (R4).":
      route.blackhole?"The most specific match, "+route.prefix+", is a blackhole route: the TGW drops matching traffic (R4).":
      candidates.some((c)=>len(c.prefix)<len(route.prefix))?"Longest prefix first: "+route.prefix+" wins before any preference is compared (R3).":
      same.length>1&&route.origin==="static"&&same.some((c)=>c.origin==="propagated")?"Same prefix: static beats propagated. AWS's order for one CIDR from different attachment types: "+ORDER+" (R3). "+BGP:
      same.length>1?"Same prefix from several attachment types, in AWS's order: "+ORDER+" (R3). The "+typeName[route.type]+" route wins; the TGW shows only the preferred one. "+BGP:
      "The only route for "+dst+" is "+route.prefix+".";
    return {route,blackhole:Boolean(route?.blackhole),candidates,why};
  }

  // ---- Network ACLs (R13, R14, R15): stateless, lowest rule number first, the first match applies ----
  const portIn=(spec,p)=>{ if (spec===undefined) return true; const [a,b=a]=spec.split("-").map(Number); return p>=a&&p<=b; };
  const protoOk=(rule,pkt)=>rule.proto==="all"||rule.proto===pkt.proto;
  function nacl(cfg,index,naclId,dir,pkt) {
    const n=index.nacls.get(naclId), rules=[...(dir==="in"?n.inbound:n.outbound)].sort((a,b)=>a.rule-b.rule), evaluated=[];
    const peer=dir==="in"?pkt.src:pkt.dst;
    for (const r of rules) {
      evaluated.push(r.rule);
      if (protoOk(r,pkt)&&covers(r.cidr,peer)&&(pkt.proto==="icmp"||r.proto==="all"||portIn(r.ports,pkt.dport))) return {action:r.action,rule:r.rule,entry:r,evaluated,dir};
    }
    evaluated.push("*");
    return {action:"deny",rule:"*",evaluated,dir};
  }
  // R14: NACLs do not filter traffic between two instances in the same subnet.
  const naclApplies=(srcSubnet,dstSubnet)=>srcSubnet!==dstSubnet;
  // R15: the TGW ENI's subnet: traffic from the TGW to an instance is checked by the outbound rules (by destination),
  // traffic from an instance to the TGW by the inbound rules (by source).
  const tgwSubnetNacl=(cfg,index,naclId,towardInstance,pkt)=>nacl(cfg,index,naclId,towardInstance?"out":"in",pkt);
  const naclRuleText=(r)=>r.rule==="*"?"* deny":r.rule+" "+r.entry.action+" "+(r.entry.proto==="all"?"all":r.entry.proto+(r.entry.ports?" "+r.entry.ports:""))+" "+(r.dir==="in"?"from ":"to ")+r.entry.cidr;

  // ---- Security groups (R16): stateful; a tracked connection allows its responses without a rule ----
  function sg(cfg,index,sgIds,dir,pkt,{tracked}={}) {
    if (tracked) return {permit:true,rule:"tracked connection (response to an allowed flow)",tracked:true};
    const peer=dir==="in"?pkt.src:pkt.dst, key=dir==="in"?"source":"dest";
    const member=(sgId,ip)=>[...index.instances.values()].some((i)=>i.ip===ip&&i.sgs.includes(sgId));
    for (const id of sgIds) for (const r of index.sgs.get(id)[dir==="in"?"inbound":"outbound"]) {
      const who=r[key], hit=index.sgs.has(who)?member(who,peer):covers(who,peer);
      if (protoOk(r,pkt)&&hit&&(pkt.proto==="icmp"||r.proto==="all"||portIn(r.ports,pkt.dport)))
        return {permit:true,rule:index.sgs.get(id).name+": "+(r.proto==="all"?"all traffic":r.proto+(r.ports?" "+r.ports:""))+(dir==="in"?" from ":" to ")+who,tracked:false};
    }
    return {permit:false,rule:"no rule allows it (security groups have no deny rules: no match = drop)",tracked:false};
  }

  // ---- Internet gateway (R20): one-to-one NAT between a private address and its public or Elastic IP ----
  // dir "in": ip is the destination as the Internet sees it; dir "out": ip is the private source. A public NAT gateway's private
  // address maps to its Elastic IP at the IGW (the NAT gateway itself translates only to its private address, R21).
  function igwNat(cfg,index,igwId,dir,ip) {
    const igw=index.igws.get(igwId), inVpc=(sn)=>index.subnets.get(sn)?.vpc===igw.vpc;
    const insts=cfg.instances.filter((i)=>i.publicIp&&inVpc(i.subnet)), nats=(cfg.natGateways??[]).filter((n)=>inVpc(n.subnet));
    if (dir==="in") {
      const i=insts.find((x)=>x.publicIp===ip), n=nats.find((x)=>x.eip===ip);
      if (i) return {from:ip,to:i.ip,inst:i,why:ip+" is the public IPv4 address of "+i.name+": the internet gateway translates the destination to its private address "+i.ip+" (one-to-one NAT, R20)."};
      if (n) return {from:ip,to:n.ip,nat:n,why:ip+" is the Elastic IP of "+n.name+": the internet gateway translates it to the NAT gateway's private address "+n.ip+" (R20, R21)."};
      return {from:ip,to:null,why:"No public address "+ip+" is associated with anything in this VPC: the internet gateway has nothing to translate it to."};
    }
    const i=insts.find((x)=>x.ip===ip), n=nats.find((x)=>x.ip===ip);
    if (i) return {from:ip,to:i.publicIp,inst:i,why:"The internet gateway translates the source "+ip+" to "+i.name+"'s public IPv4 address "+i.publicIp+" (one-to-one NAT, R20); the instance itself only knows its private address."};
    if (n) return {from:ip,to:n.eip,nat:n,why:"The internet gateway translates the NAT gateway's private address "+ip+" to its Elastic IP "+n.eip+" (R20, R21)."};
    const who=cfg.instances.find((x)=>x.ip===ip);
    return {from:ip,to:null,why:(who?who.name+" ("+ip+")":ip)+" has no public IPv4 address: the internet gateway has no one-to-one mapping for it, so the packet cannot reach the Internet (R20; where exactly AWS discards it is not documented, ≈ 10)."};
  }
  // ---- NAT gateway (R21): source NAT (PAT) to its private address; no inbound connections; 350 s idle → RST ----
  // The port is illustrative and deterministic (≈: AWS documents only the 1024-65535 range).
  const natPort=(p)=>{let h=2166136261;for (const ch of p.src+":"+p.sport+">"+p.dst+":"+p.dport) h=Math.imul(h^ch.charCodeAt(0),16777619)>>>0;return 1024+h%64512;};
  function natgw(cfg,index,natId,pkt,{inbound=false,idle=false}={}) {
    const n=index.natGateways.get(natId);
    if (inbound) return {action:"drop",nat:n,why:n.name+" does not accept unsolicited inbound connections: it only translates connections initiated from inside the VPC (R21). Nothing behind it is reachable from the Internet by its Elastic IP."};
    if (idle) return {action:"rst",nat:n,why:"The connection was idle for 350 seconds or more: "+n.name+" timed it out, and it answers a packet that tries to continue it with a TCP RST (not a FIN) (R21). IdleTimeoutCount rose when the connection went idle."};
    const port=pkt.proto==="icmp"?null:natPort(pkt);
    return {action:"translate",nat:n,src:n.ip,port,why:n.name+" translates the source "+pkt.src+(port?":"+pkt.sport:"")+" to its own private address "+n.ip+(port?":"+port+" (a port from 1024-65535, ≈ the value)":"")+
      "; the internet gateway then maps "+n.ip+" to the Elastic IP "+n.eip+" (R21). Replies come back to "+n.ip+" and are translated back to "+pkt.src+"."};
  }

  // ---- MTU (R5, R6, R7; EC2 9001) ----
  // segment: "tgw:vpc" | "tgw:dxgw" | "tgw:vpn" | "vpn" | "vif:<id>" | "ec2:<instance>"
  function pathMtu(cfg,index,segment,{size,df=true}) {
    const [kind,id]=segment.split(":");
    const mtu=kind==="tgw"?(id==="vpn"?1500:8500):kind==="vpn"?1446:kind==="vif"?index.vifs.get(id).mtu:kind==="ec2"?index.instances.get(id).mtu:1500;
    // TGW PMTUD (ICMP Fragmentation Needed) only for traffic entering on a VPC (or Connect) attachment (R5).
    const icmp=size>mtu&&df&&(kind==="tgw"&&id==="vpc");
    const why=size<=mtu?size+" bytes fit the "+mtu+"-byte MTU.":
      kind==="tgw"?size+" bytes exceed the TGW MTU of "+mtu+(id==="vpc"?": entering on a VPC attachment, the TGW drops it and returns ICMP Fragmentation Needed (R5).":": the TGW drops it; it sends ICMP Fragmentation Needed only for traffic entering on a VPC attachment, not on "+(id==="vpn"?"VPN":"Direct Connect")+" (R5).")
      :kind==="vpn"?size+" bytes exceed the Site-to-Site VPN MTU of 1446 (R7): no jumbo frames, no PMTUD from AWS.":size+" bytes exceed the MTU of "+mtu+".";
    return {mtu,ok:size<=mtu,icmp,why};
  }

  // ---- ESP (AES-GCM, RFC 4106: 8-byte IV, 16-byte ICV, padding to 4 bytes; tunnel mode: the inner IP packet is the payload) ----
  function espSize(transform,inner) {
    const iv=8, icv=16, pad=(4-(inner+2)%4)%4, esp=8+iv+inner+pad+2+icv;
    return {outer:20+esp,iv,icv,pad,esp};
  }

  // ---- Header stacks (the x-ray), shared by both segments. Layer IDs are the diff keys and never change. ----
  const ORIG="Original packet", VIFG="Direct Connect VIF", VPNG="IPsec · Site-to-Site VPN";
  const protoNo={TCP:"6 (TCP)",UDP:"17 (UDP)",ICMP:"1 (ICMP)"};
  // A TCP walk is the first segment of its direction: the SYN, or the SYN-ACK of a reply (60 bytes, ≈ the options a host sends).
  const tcpLen=60;
  const x={
    eth:(src,dst,desc=[])=>({id:"eth",name:"Ethernet",group:ORIG,fields:[["src",src],["dst",dst]],...(desc.length?{desc}:{})}),
    dot1q:(vlan)=>({id:"dot1q",name:"802.1Q",group:VIFG,fields:[["VLAN",String(vlan)]]}),
    length:(f)=>f.protocol==="TCP"?tcpLen:f.size,
    ip:(f)=>({id:"ip",name:"IP",group:ORIG,fields:[["src",f.srcIp],["dst",f.dstIp],["protocol",protoNo[f.protocol]],["length",String(x.length(f))],["flags",f.df?"DF":"none"]],
      ...(f.protocol==="TCP"?{approx:["length"]}:{})}),
    l4:(f,mss)=>f.protocol==="ICMP"?{id:"l4",name:"ICMP",group:ORIG,fields:[["type",f.reply?"echo reply":"echo request"]]}:
      f.protocol==="UDP"?{id:"l4",name:"UDP",group:ORIG,fields:[["ports",f.srcPort+" → "+f.dstPort]]}:
      {id:"l4",name:"TCP",group:ORIG,fields:[["ports",f.srcPort+" → "+f.dstPort],["flags",f.reply?"SYN-ACK":"SYN"],["MSS",String(mss)]]},
    set:(stack,id,key,val)=>stack.map((l)=>l.id===id?{...l,fields:l.fields.map(([k,v])=>[k,k===key?val:v])}:l),
    mark:(stack,id,key)=>stack.map((l)=>l.id===id?{...l,approx:[...new Set([...(l.approx??[]),key])]}:l),
    get:(stack,id,key)=>stack.find((l)=>l.id===id)?.fields.find(([k])=>k===key)?.[1],
    inner:(stack)=>stack.filter((l)=>l.id==="ip"||l.id==="l4"),
    // Tunnel-mode ESP around the inner IP packet (no NAT-T in the lab: no outer UDP).
    esp:(stack,src,dst,transform,spi)=>{
      const ins=x.inner(stack), z=espSize(transform,Number(x.get(ins,"ip","length")));
      return [{id:"outer-ip",name:"Outer IP",group:VPNG,fields:[["src",src],["dst",dst],["protocol","50 (ESP)"],["length",String(z.outer)]]},
        {id:"esp",name:"ESP",group:VPNG,fields:[["SPI",spi],["seq","1"],["IV",z.iv+" bytes"]],approx:["SPI","seq"],enc:true},
        ...ins,{id:"esp-trailer",name:"ESP trailer",group:VPNG,fields:[["pad",String(z.pad)],["next header","4 (IPv4)"],["ICV",z.icv+" bytes"]]}];
    },
  };
  // Deterministic, illustrative SPIs: the one the receiver chose for this tunnel (≈).
  const spi=(from,to)=>{let h=2166136261;for (const ch of from+">"+to) h=Math.imul(h^ch.charCodeAt(0),16777619)>>>0;return "0x"+(h|0x10000000).toString(16).slice(-8);};
  // Give each step its stack: s.x = {stack?, read?} set while the walk was built (then removed).
  function stacks(steps,arrival) {
    Xray.walk(steps,arrival,(s)=>s.x);
    for (const s of steps) delete s.x;
    return steps;
  }

  // Scene node IDs for the transports (pack-wide): the first DX connection is "dx", the Internet "inet", the first VPN on a TGW
  // "vpn" and the first on a VGW "vpnl"; anything else keeps its config ID.
  const node={
    dx:(cfg,connId)=>cfg.dx.connections[0]?.id===connId?"dx":connId,
    inet:"inet",
    vpn:(cfg,vpnId)=>{const c=cfg.vpn.connections, t=c.find((v)=>v.attach.tgw), g=c.find((v)=>v.attach.vgw);return t?.id===vpnId?"vpn":g?.id===vpnId?"vpnl":vpnId;},
  };
  // The VPC Flow Logs default record (version 2) for a rejected packet on an ENI (R17); packets, bytes, start and end are illustrative.
  const protoNum={tcp:6,udp:17,icmp:1};
  // action ACCEPT: a packet the ENI's security group and NACL let through, dropped later by something flow logs do not see.
  const flowLog=(cfg,eni,p,action="REJECT")=>"2 "+cfg.account+" "+eni+" "+p.src+" "+p.dst+" "+(p.proto==="icmp"?"0 0":p.sport+" "+p.dport)+" "+protoNum[p.proto]+" 1 "+(p.bytes??60)+" 1764673200 1764673260 "+action+" OK (packets, bytes, start and end ≈)";
  // A TGW flow log record's identifying fields and the loss counter (R18); the counts are illustrative.
  const tgwFlowLog=(tgw,att,p,counter)=>"tgw-id "+tgw.awsId+" · tgw-attachment-id "+att.awsId+" · srcaddr "+p.src+" · dstaddr "+p.dst+" · "+counter+" 1 (≈ count)";

  return {RANK,x,spi,stacks,node,flowLog,tgwFlowLog,faults,vifUp,activeTunnel,pathUp,SOURCES,sourceName,vgwRoutes,vgwSelect,routesOf,vpcRoute,tgwRoutes,tgwRoute,typeName,
    nacl,naclApplies,tgwSubnetNacl,naclRuleText,sg,igwNat,natgw,pathMtu,espSize,covers};
})();

if (typeof module!=="undefined") module.exports=AwsLib;
