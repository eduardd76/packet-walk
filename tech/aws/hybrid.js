"use strict";
// The Hybrid flavor (DX · VPN · TGW): one packet between the data centre and a VPC, stitched from two segments at the seam.
// On-prem → AWS: AwsOnprem.outbound (… handoff) | AwsCloud.inbound (transit …). AWS → on-prem: AwsCloud.outbound (… transit) |
// AwsOnprem.inbound (edge-in …). The hand-off is the packet on the wire (exit.packet), its path, and the firewall session.
// A reply (flow.reply) first walks the request in the opposite direction: its session and tracked connection decide the return.
const AwsHybrid = (() => {
  const Flavors = typeof AwsFlavors!=="undefined" ? AwsFlavors : require("./flavors.js");
  const Lib = typeof AwsLib!=="undefined" ? AwsLib : require("./lib.js");
  const Onprem = typeof AwsOnprem!=="undefined" ? AwsOnprem : require("./onprem.js");
  const Cloud = typeof AwsCloud!=="undefined" ? AwsCloud : require("./cloud.js");
  const Lab = () => typeof AwsLab!=="undefined" ? AwsLab : require("./model.js");
  const {x}=Lib;
  const LEGS={onprem:{label:"On-prem",color:"#5cc8e6"},dx:{label:"Direct Connect",color:"#b28cff"},vpn:{label:"Site-to-Site VPN",color:"#b28cff"},inet:{label:"Internet",color:"#b28cff"},aws:{label:"AWS",color:"#5fc9b0"}};

  // DNS (R29): the private answer only through the Resolver inbound endpoint (resolverForward); otherwise the query leaves for
  // the Internet (no conditional forwarder, or dnsPublic: everything forwarded out) and the public zone answers.
  function resolveName(cfg,rec,flow) {
    const R=cfg.dns.resolver;
    if (flow.resolverForward) return {name:rec.name,ip:rec.private,public:false,text:rec.name+" → "+rec.private+" (Resolver inbound endpoint "+R.inbound[0]+")",
      detail:"The on-prem DNS server forwards "+R.domain+" to the Route 53 Resolver inbound endpoint ("+R.inbound.join(", ")+"), which answers from the private hosted zone: "+rec.private+". "+
        "The DNS query itself (UDP or TCP 53 to "+R.inbound[0]+") crosses the same Direct Connect and TGW path, allowed by the subnet's network ACL and the endpoint's security group "+R.securityGroup+"; it is not walked here (≈)."};
    return {name:rec.name,ip:rec.public,public:true,text:rec.name+" → "+rec.public+" (public zone)",
      detail:flow.dnsPublic?"The on-prem DNS server forwards every query to an Internet resolver, so the public zone answers: "+rec.public+".":
        "The on-prem DNS server has no conditional forwarder for "+R.domain+": the query goes to the Internet and the public zone answers "+rec.public+" (the Amazon DNS server answers only inside the VPC, R29)."};
  }
  // An endpoint: an instance (aws), an on-prem host (onprem), a DNS name (resolved), an outside address (ext).
  function endpoint(cfg,index,id,flow) {
    const byIp=(ip,name,extra={})=>{
      const i=index.instanceByIp(ip), h=index.onpremHostByIp(ip);
      return i?{side:"aws",id:i.id,ip,name:name??i.name,inst:i,...extra}:h?{side:"onprem",id:h.id,ip,name:name??h.name,host:h,...extra}:{side:"outside",id,ip,name:name??ip,...extra};
    };
    if (id==="ext") return byIp(flow.externalIp,flow.externalIp);
    const i=index.instances.get(id), h=index.onpremHosts.get(id), rec=cfg.dns.records.find((r)=>r.id===id);
    if (i) return {side:"aws",id,ip:i.ip,name:i.name,inst:i};
    if (h) return {side:"onprem",id,ip:h.ip,name:h.name,host:h};
    if (rec) { const dns=resolveName(cfg,rec,flow); const e=byIp(dns.ip,undefined,{dns}); return {...e,name:rec.name+(e.side==="aws"?" ("+e.name+")":"")}; }
    throw new Error("Unknown endpoint "+id+".");
  }
  const pathText=(cfg,index,path)=>{
    if (!path) return null;
    const [kind,rest]=path.split(":");
    if (kind==="vif") { const v=index.vifs.get(rest); return "Direct Connect · "+v.type+" VIF "+v.vlan; }
    if (kind==="vpn") { const [id,t]=rest.split("/"); return "Site-to-Site VPN · "+index.vpns.get(id).name+" tunnel "+t.replace("tunnel",""); }
    return "Internet";
  };
  const kindOf=(path)=>path?path.startsWith("vif:")?"Direct Connect":path.startsWith("vpn:")?"VPN":"Internet":null;

  function trace(cfg0,index0,flow) {
    const {cfg,index}=Lab().applyMistakes(cfg0,index0,flow);
    const ping=flow.traffic==="ping"||flow.traffic==="ping-df";
    const protocol=ping?"ICMP":(flow.protocol??"TCP").toUpperCase(), reply=Boolean(flow.reply);
    const src=endpoint(cfg,index,flow.source,flow), dst=endpoint(cfg,index,flow.destination,flow);
    const f={...flow,protocol,reply,srcPort:ping?0:flow.srcPort??51000,dstPort:ping?0:flow.dstPort??443,size:flow.size??(ping?1500:1400),df:ping?flow.traffic==="ping-df":flow.df??true,
      srcIp:src.ip,dstIp:dst.ip,srcName:src.name,dstName:dst.name,...(dst.dns?{dns:dst.dns}:{})};
    const fl=Lib.faults(flow.unavailableSpine), advertise=Onprem.advertise(cfg), awsRoutes=Cloud.advertised(cfg,index,fl);
    // A reply rides on the request's connection: walk the request first (same lab, same faults) for its session and path.
    let opposite=null;
    if (reply) opposite=trace(cfg0,index0,{...flow,source:flow.destination,destination:flow.source,srcPort:flow.dstPort,dstPort:flow.srcPort,reply:false});
    const session=opposite?.outcome==="deliver"?opposite.onprem.session:null, tracked=opposite?.outcome==="deliver";
    let first, second=null, path=null;
    if (src.side==="onprem") {
      first=Onprem.outbound(cfg,index,{...f,session},{awsRoutes});
      if (first.exit) { path=first.exit.path; second=Cloud.inbound(cfg,index,{...f,tracked},{arrival:first.exit.packet,path,advertise}); }
    } else if (src.side==="aws"&&dst.side!=="aws") {
      first=Cloud.outbound(cfg,index,{...f,tracked},{advertise});
      if (first.exit) { path=first.exit.path; second=Onprem.inbound(cfg,index,f,{arrival:first.exit.packet,path,session}); }
    } else {
      // Between two instances, or from outside: other flavors walk these.
      const at=src.side==="aws"?index.subnets.get(src.inst.subnet).vpc:cfg.onprem.devices.find((d)=>d.role==="core").id;
      const arrival=[x.ip(f),x.l4(f,1460)];
      const steps=[{id:"stop",label:"Not here",title:"Not a hybrid path",at,detail:src.side==="aws"?"Both ends are in AWS: this flavor walks traffic between the data centre and a VPC. Inside the VPC and Multi-VPC walk this path.":
        "The Hybrid flavor starts at an on-prem host or an instance.",facts:[["Source",f.srcName],["Destination",f.dstName],...(src.side==="aws"?[["On-prem equivalent","Traffic that never crosses the WAN edge."]]:[])],
        check:src.side==="aws"?{on:"AWS CLI",cmd:"aws ec2 describe-route-tables --filters Name=association.subnet-id,Values="+index.subnets.get(src.inst.subnet).awsId,why:"the route that would carry it",approx:false}:
          {on:cfg.onprem.devices.find((d)=>d.role==="core").name,cmd:"show ip route "+f.dstIp,why:"the route that would carry it",approx:false},packet:arrival}];
      first={steps,outcome:"unsupported",arrival};
    }
    const steps=[...first.steps,...(second?.steps??[])], outcome=second?second.outcome:first.outcome;
    // Legs: on-prem, the transport (Direct Connect, VPN or Internet), AWS, in walk order.
    const onpremIds=new Set(cfg.onprem.devices.map((d)=>d.id)), legKind=(s)=>onpremIds.has(s.at)?"onprem":s.id==="transit"?(path?.startsWith("vpn:")?"vpn":s.at==="inet"?"inet":"dx"):"aws";
    const order=[];
    for (const s of steps) { const k=legKind(s); if (order.at(-1)!==k) order.push(k); s.leg=order.length; }
    const legs=order.map((k)=>({...LEGS[k]}));
    // Scene: the nodes the walk uses are open; the DXGW of the VIF in use is drawn above it (a BGP route server, never a step).
    const used=new Set(steps.map((s)=>s.at)), vif=path?.startsWith("vif:")?path.slice(4):null;
    if (vif) used.add(index.vifs.get(vif).dxgw);
    const side=(e,isSrc)=>{
      if (e.side==="aws") { const i=e.inst; return {at:index.subnets.get(i.subnet).vpc,label:e.name,port:i.eni+" · "+i.ip+" · "+i.sgs.map((g)=>index.sgs.get(g).name).join(", ")}; }
      if (e.side==="onprem") return {at:e.host.device,label:e.name,port:"VLAN "+e.host.vlan+" · "+e.ip};
      return {at:isSrc?"inet":"inet",label:e.name,port:e.ip,cloud:true};
    };
    const web=side(src,true), app=side(dst,false);
    const {nodes,links}=Lab().layout(cfg,index,{used,web,app,vif,faults:fl});
    const transit=steps.find((s)=>s.id==="transit");
    const run={nodes,links,steps,outcome,spine:transit?.at??"dx",packet:first.arrival,legs,flavor:"hybrid",
      source:{id:src.id,name:src.name,ip:src.ip},destination:{id:dst.id,name:dst.name,ip:dst.ip},protocol,srcPort:f.srcPort,dstPort:f.dstPort,host:dst.name,reply,
      onprem:{session:(src.side==="onprem"?first.session:second?.session)??null},path:pathText(cfg,index,path),pathKind:kindOf(path),dns:dst.dns??null,
      ...(first.stopText?{stopText:first.stopText}:{}),...(first.deliverText?{deliverText:first.deliverText}:{})};
    if (reply&&opposite) run.returnPath=!opposite.pathKind||!run.pathKind?"—":opposite.pathKind===run.pathKind?"same path ("+run.pathKind+")":"asymmetric: request "+(opposite.pathKind==="Direct Connect"?"DX":opposite.pathKind)+", reply "+(run.pathKind==="Direct Connect"?"DX":run.pathKind);
    return run;
  }

  Flavors.add({id:"hybrid",label:"Hybrid (DX · VPN · TGW)",title:"AWS hybrid packet walk",trace});
  return {trace,resolveName,endpoint};
})();

if (typeof module!=="undefined") module.exports=AwsHybrid;
