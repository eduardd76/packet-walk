"use strict";
// The AWS segment of the Hybrid walk: from the Direct Connect location or the AWS VPN endpoint to the instance, and back.
// It never reads cfg.onprem: what on-prem advertises comes through the seam (ctx.advertise), the packet as ctx.arrival.
//   advertised(cfg, index, faults) → [{prefix, path, from, asPath}]    what AWS advertises to on-prem (R10)
//   inbound(cfg, index, flow, {arrival, path, advertise}) → {steps, outcome}        transit … deliver
//   outbound(cfg, index, flow, {advertise}) → {steps, exit?, outcome, arrival}      ingress … transit
// Every step carries its AWS CLI command (check.on "AWS CLI") and an "On-prem equivalent" fact; every drop a flow log record.
// The first step on a TGW, a VGW or an instance carries the Reachability Analyzer pair (R26: it sees only the AWS side).
const AwsCloud = (() => {
  const Lib = typeof AwsLib!=="undefined" ? AwsLib : require("./lib.js");
  const {x}=Lib;
  const ck=(cmd,why,approx=false)=>({on:"AWS CLI",cmd,why,approx});
  const EQ="On-prem equivalent";
  const pktOf=(f)=>({src:f.srcIp,dst:f.dstIp,proto:f.protocol.toLowerCase(),sport:f.srcPort,dport:f.dstPort,bytes:x.length(f)});
  const vtiEq=(conn)=>"The far end of a route-based IPsec VTI with "+(conn.routing==="bgp"?"BGP over the tunnel.":"static routes on both ends.");
  // I5: a TGW VPN attachment load-balances equal BGP paths across both tunnels (how-transit-gateways-work).
  const ecmp=(conn)=>conn.attach.tgw?[["ECMP","VpnEcmpSupport is enabled by default: equal BGP paths on both tunnels → ECMP per flow; a stateful customer gateway must treat both tunnels as one zone."]]:[];
  const gwName=(index,id)=>{const g=index.tgws.get(id)??index.vgws.get(id);return g?g.name+" ("+g.awsId+")":id;};
  const what=(f)=>f.protocol==="ICMP"?"ICMP echo "+(f.reply?"reply":"request"):f.protocol+" "+f.srcPort+" → "+f.dstPort;

  // R10: over a transit VIF, a TGW association advertises exactly its allowed prefixes (from the DXGW's ASN); over a private VIF,
  // a VGW association advertises the VPC CIDR filtered by the allowed prefixes (same or smaller); over a BGP VPN on a TGW,
  // the routes of the route table the VPN attachment is associated with. Paths that are down advertise nothing.
  function advertised(cfg,index,faults) {
    const out=[];
    for (const v of cfg.dx.vifs) {
      if (!Lib.vifUp(index,v.id,faults)) continue;
      const g=index.dxgws.get(v.dxgw);
      for (const a of g.associations) {
        // The path starts with the DXGW's ASN; whether the TGW's ASN follows it is not documented (≈).
        if (v.type==="transit"&&index.tgws.has(a.to)) for (const p of a.allowed) out.push({prefix:p,path:"vif:"+v.id,from:"dxgw:"+g.id,asPath:[g.asn],approx:true});
        if (v.type==="private"&&index.vgws.has(a.to)) {
          const cidr=index.vpcs.get(index.vgws.get(a.to).vpc).cidr;
          if (a.allowed.some((p)=>Lib.covers(p,cidr.split("/")[0])&&Number(cidr.split("/")[1])>=Number(p.split("/")[1]))) out.push({prefix:cidr,path:"vif:"+v.id,from:"dxgw:"+g.id,asPath:[g.asn],approx:true});
        }
      }
    }
    for (const c of cfg.vpn.connections) {
      if (c.routing!=="bgp"||Lib.activeTunnel(cfg,index,c.id,faults)===null) continue;
      const tgw=index.tgws.get(c.attach.tgw), att=tgw?.attachments.find((a)=>a.type==="vpn"&&a.resource===c.id);
      if (!att) continue;
      for (const r of Lib.tgwRoutes(cfg,index,att.routeTable,{advertise:[],faults})) if (!r.blackhole&&r.attachment!==att.id) out.push({prefix:r.prefix,path:"vpn:"+c.id,from:"tgw:"+tgw.id,asPath:[tgw.asn]});
    }
    return out;
  }

  // A walk under construction: steps with their stack changes (s.x), the running stack, the outcome.
  function walk(cfg,index,flow,ctx,arrival) {
    const w={cfg,index,f:flow,ctx:{advertise:ctx.advertise,faults:Lib.faults(flow.unavailableSpine)},steps:[],stack:arrival,arrival,outcome:"deliver",firstAws:true};
    w.add=(at,id,label,title,detail,facts,check,extra={},change={})=>{ if (change.stack) w.stack=change.stack; w.steps.push({id,label,title,at,detail,facts,check,...extra,x:change}); };
    // The first step on a TGW, a VGW or an instance: Reachability Analyzer, the AWS packet-tracer (R26).
    w.analyzer=(source,fallback)=>{
      if (!w.firstAws) return fallback;
      w.firstAws=false;
      const dst=index.instanceByIp(flow.dstIp), p=pktOf(flow);
      // Reachability Analyzer analyses TCP and UDP only and never checks MTU: an ICMP walk gets the tool that does.
      if (p.proto==="icmp") {
        const no="Reachability Analyzer has no ICMP and no MTU check, so it cannot analyse this walk.";
        if (fallback) return {...fallback,why:fallback.why+". "+no};
        const src=index.instanceByIp(flow.srcIp);
        return {on:src.name,cmd:"ping "+(flow.df?"-M do ":"")+"-s "+(flow.size-28)+" "+flow.dstIp,why:no+" On "+src.name+", ping with DF set ("+flow.size+" bytes with the 28-byte header) shows where the path MTU breaks; the TGW flow log counts packets-lost-mtu-exceeded.",approx:false};
      }
      const proto=p.proto==="udp"?"udp":"tcp", port=" --destination-port "+p.dport;
      return ck("aws ec2 create-network-insights-path --source "+source+(index.instanceByIp(flow.srcIp)?"":" --source-ip "+flow.srcIp)+(dst?" --destination "+dst.awsId:" --destination-ip "+flow.dstIp)+" --protocol "+proto+port+
        " · aws ec2 start-network-insights-analysis --network-insights-path-id nip-…",
        "Reachability Analyzer is the AWS packet-tracer: it checks the AWS side only (TGW route tables, VPC route tables, network ACLs, security groups) and names the component that blocks; it cannot see on-prem (R26).");
    };
    w.done=(r={})=>({outcome:w.outcome,...r,steps:Lib.stacks(w.steps,arrival),arrival});
    return w;
  }

  // ---- The TGW: tgw-in (association, MTU), tgw-route (R3, R4), then the attachment it chose ----
  function tgwIn(w,tgw,att,entering) {
    const {cfg,index,f}=w, rt=index.tgwRts.get(att.routeTable), size=x.length(f);
    const kind=att.type==="vpc"?"VPC":att.type==="dxgw"?"Direct Connect gateway":"Site-to-Site VPN";
    const mtu=Lib.pathMtu(cfg,index,"tgw:"+att.type,{size,df:f.df});
    let subnetFact=[];
    if (att.type==="vpc") {
      // R15: from an instance to the TGW, the TGW subnet's inbound rules (by source) are evaluated.
      const eni=att.enis[0], sn=index.subnets.get(eni.subnet), n=Lib.tgwSubnetNacl(cfg,index,sn.nacl,false,pktOf(f));
      subnetFact=[["TGW subnet NACL",sn.nacl+" inbound rule "+n.rule+" "+n.action+" (R15: from an instance to the TGW ENI, the TGW subnet's inbound rules apply, by source)"]];
    }
    const facts=[["Attachment",att.id+" ("+att.awsId+") · "+kind],["Route table",rt.name],["Association",att.id+" is associated with "+rt.name+" (exactly one route table per attachment, R4)"],
      ["MTU",mtu.mtu+" bytes ("+(att.type==="vpn"?"VPN attachment":"between VPCs and Direct Connect")+", R5)"],...subnetFact,
      [EQ,"The VRF of the ingress interface on a routed core: the attachment's association decides which route table looks the packet up."]];
    const plain=ck("aws ec2 describe-transit-gateway-attachments --transit-gateway-attachment-ids "+att.awsId,"Association.TransitGatewayRouteTableId is "+rt.awsId+" ("+rt.name+"), State available");
    if (!mtu.ok) {
      w.add(tgw.id,"tgw-in","Attach",tgw.name+": "+size+" bytes exceed "+mtu.mtu,"The packet enters "+tgw.name+" on "+att.id+" ("+kind+"). "+mtu.why+
        (mtu.icmp?" "+f.srcName+" learns the path MTU and can send smaller packets.":" ≈ AWS does not document what happens to an oversized packet on this attachment; the twin drops it silently (≈ 14)."),
        [...facts,...(mtu.icmp?[["ICMP","Fragmentation Needed, MTU "+mtu.mtu+" to "+f.srcIp]]:[]),["Flow log",Lib.tgwFlowLog(tgw,att,pktOf(f),"packets-lost-mtu-exceeded")]],
        w.analyzer(att.awsId,plain),{drop:true,badge:{text:"✗ "+size+" > MTU "+mtu.mtu,tone:"deny"}},{read:{ip:["length","flags"]}});
      w.outcome="unreachable";
      return false;
    }
    w.add(tgw.id,"tgw-in","Attach",tgw.name+": in on "+att.id,"The packet enters "+tgw.name+" ("+tgw.awsId+") on "+att.id+", the "+kind+" attachment. An attachment is associated with exactly one route table: "+rt.name+" ("+rt.awsId+") looks this packet up (R4)."+
      (entering?"":" "+size+" bytes fit the TGW MTU of "+mtu.mtu+"."),facts,w.analyzer(att.awsId,plain),{},{read:{ip:["dst"]}});
    return true;
  }
  const routeText=(index,r)=>r.blackhole?r.prefix+" → blackhole (static)":r.prefix+" → "+r.attachment+" ("+r.origin+")";
  function tgwRoute(w,tgw,att) {
    const {cfg,index,f}=w, rt=index.tgwRts.get(att.routeTable), d=Lib.tgwRoute(cfg,index,rt.id,f.dstIp,w.ctx), p=pktOf(f);
    const cands=d.candidates.map((c)=>c.blackhole?c.prefix+" → blackhole (static)":c.prefix+" → "+c.attachment+" ("+(c.origin==="static"?"static":c.origin==="prefix-list"?"prefix list":Lib.typeName[c.type])+")").join(" · ");
    const props=tgw.attachments.filter((a)=>(a.propagateTo??[]).includes(rt.id)).map((a)=>a.id);
    const facts=[["Route",d.route?routeText(index,d.route):"none"],["Candidates",cands||"none"],["Why",d.why],["Propagations into "+rt.name,props.join(", ")||"none"],
      [EQ,"A routed core with a VRF per route table: association = which VRF the ingress interface is in; propagation = which VRFs import its routes; blackhole = a route to Null0."]];
    const cmd="aws ec2 search-transit-gateway-routes --transit-gateway-route-table-id "+rt.awsId+" --filters \"Name=route-search.longest-prefix-match,Values="+f.dstIp+"/32\"";
    if (!d.route||d.blackhole) {
      w.add(tgw.id,"tgw-route","Route table",tgw.name+": "+(d.blackhole?"blackhole "+d.route.prefix:"no route in "+rt.name),d.why+(d.blackhole?" A blackhole route is the TGW's Null0.":" Without a propagation from the Direct Connect gateway or the VPN, "+rt.name+" holds nothing toward on-prem, even though the VPC route table sent the packet to the TGW."),
        [...facts,["Flow log",Lib.tgwFlowLog(tgw,att,p,d.blackhole?"packets-lost-blackhole":"packets-lost-no-route")]],
        ck(cmd+" · aws ec2 get-transit-gateway-route-table-propagations --transit-gateway-route-table-id "+rt.awsId,d.blackhole?"the route "+d.route.prefix+" with State blackhole":"no route matches "+f.dstIp+"; the propagations list shows which attachments feed "+rt.name),
        {drop:true,badge:{text:d.blackhole?"✗ blackhole":"✗ no route",tone:"deny"}},{read:{ip:["dst"]}});
      w.outcome="unreachable";
      return null;
    }
    const out=index.attachments.get(d.route.attachment), same=d.candidates.filter((c)=>c.prefix===d.route.prefix&&c!==d.route);
    const short={dxgw:"DXGW",vpn:"VPN",vpc:"VPC",static:"static"};
    const badge=same.length?(d.route.origin==="static"?"static beats ":short[d.route.type]+" wins over ")+[...new Set(same.map((c)=>short[c.origin==="static"?"static":c.type]))].join(", "):
      d.candidates.length>1?d.route.prefix+" (longest prefix)":null;
    // R5: the TGW clamps the MSS (the value is ≈ 5: the twin uses the egress attachment's MTU − 40, 1406 for a VPN, R7).
    const mss=f.protocol==="TCP"?Number(x.get(w.stack,"l4","MSS")):null, clampTo=out.type==="vpn"?1406:8460, clamp=mss!==null&&mss>clampTo;
    w.add(tgw.id,"tgw-route","Route table",tgw.name+": "+d.route.prefix+" → "+out.id,d.why+" The packet leaves on "+out.id+" ("+Lib.typeName[out.type]+")."+
      (clamp?" The TGW clamps the TCP MSS: "+mss+" becomes "+clampTo+" (≈ the value; R5 documents the clamping, not the number).":""),
      [...facts,...(clamp?[["MSS",mss+" → "+clampTo+" (≈)"]]:[]),...(["dxgw","vpn"].includes(out.type)&&d.candidates.some((c)=>["dxgw","vpn"].includes(c.type))?[["Lesson",
        "AS-path prepend or MED cannot move AWS-to-on-prem traffic from Direct Connect to the VPN: only a longer prefix or a static route can, because the attachment type is compared before any BGP attribute. The local-preference communities 7224:7100/7200/7300 choose between Direct Connect paths only."]]:[])],ck(cmd,"the route "+d.route.prefix+" → "+out.awsId+" ("+out.id+"), type "+d.route.origin+(same.length?"; the TGW lists only the preferred route for "+d.route.prefix:"")),
      badge?{badge:{text:badge,tone:"permit"}}:{},clamp?{stack:x.mark(x.set(w.stack,"l4","MSS",String(clampTo)),"l4","MSS"),read:{ip:["dst"]}}:{read:{ip:["dst"]}});
    return out;
  }

  // ---- Into a VPC: vpc-route (R1, R2), nacl-in (R13, R15), sg-in (R16), deliver ----
  function intoVpc(w,vpc,{rtb,viaSubnet,tgwEni}) {
    const {cfg,index,f}=w, dst=index.instanceByIp(f.dstIp), dsn=dst&&index.subnets.get(dst.subnet), r=Lib.vpcRoute(cfg,index,rtb.id,f.dstIp,w.ctx), p=pktOf(f);
    const gw=dsn?dsn.cidr.split("/")[0].replace(/\d+$/,(n)=>String(Number(n)+1)):"the subnet's .1", vsn=index.subnets.get(viaSubnet??dst?.subnet);
    const tsn=tgwEni&&index.subnets.get(tgwEni.subnet);
    const rtFacts=[["Route table",rtb.id+" ("+rtb.awsId+")"+(vsn?" of "+vsn.id+(tsn?" (the TGW subnet)":""):"")],["Route",r.route?r.route.prefix+" "+r.route.target:"none"],["Why",r.why],
      ...(tsn?[["TGW ENI",tgwEni.ip+" in "+tsn.id+" ("+tsn.az+(dsn&&tsn.az===dsn.az?", the destination's AZ":"")+"; ≈ AWS does not document which TGW ENI receives traffic from Direct Connect or a VPN)"]]:[]),[EQ,"The default gateway at "+gw+" that every subnet has; it is distributed, never a box you can log in to."]];
    const rtCheck=ck("aws ec2 describe-route-tables --filters Name=association.subnet-id,Values="+(vsn??index.vpcSubnets.get(vpc.id)[0]).awsId,"the route "+(r.route?.prefix??"")+" with GatewayId local");
    if (!r.route||r.route.target!=="local"||!dst||dst.subnet&&index.subnets.get(dst.subnet).vpc!==vpc.id) {
      w.add(vpc.id,"stop","Route",vpc.name+": nothing answers "+f.dstIp,(r.route?.target==="local"?r.why+" No instance in "+vpc.name+" has "+f.dstIp+", so the packet goes nowhere.":r.why),rtFacts,rtCheck);
      w.outcome="unreachable";
      return;
    }
    w.add(vpc.id,"vpc-route","Route",vpc.name+": "+r.route.prefix+" local",r.why+" "+dst.name+" is in "+dsn.name+" ("+dsn.cidr+", "+dsn.az+").",rtFacts,rtCheck,{},{read:{ip:["dst"]}});
    // NACLs: the TGW subnet's outbound rules (R15) when the packet comes from the TGW ENI, then the destination subnet's inbound rules.
    const tgwN=tsn&&Lib.tgwSubnetNacl(cfg,index,tsn.nacl,true,p);
    const n=Lib.nacl(cfg,index,dsn.nacl,"in",p), acl=index.nacls.get(dsn.nacl);
    const deny=tgwN?.action==="deny"?tgwN:n.action==="deny"?n:null;
    const nFacts=[...(tgwN?[["TGW subnet NACL",tsn.nacl+" outbound rule "+tgwN.rule+" "+tgwN.action+" (R15: traffic from the TGW ENI to an instance is checked by the TGW subnet's outbound rules, by destination)"]]:[]),
      ["NACL",acl.id+" ("+acl.awsId+") inbound"],["Rule",String(n.rule)],["Match",Lib.naclRuleText(n)],["Evaluated",n.evaluated.join(", ")],
      [EQ,"A stateless ACL on the subnet's SVI, first match by sequence number, implicit deny."]];
    const nCheck=ck("aws ec2 describe-network-acls --filters Name=association.subnet-id,Values="+dsn.awsId,"Entries with Egress false, RuleNumber "+n.rule+(n.rule==="*"?" (32767, the default deny)":"")+": "+Lib.naclRuleText(n));
    if (deny) {
      w.add(vpc.id,"nacl-in","NACL",acl.id+": "+(deny===n?"inbound rule "+n.rule+" denies":"the TGW subnet's NACL denies"),"Network ACLs are stateless: every packet is checked against the rules in number order and the first match applies (R13). "+Lib.naclRuleText(deny)+" matches "+what(f)+" from "+f.srcIp+".",
        [...nFacts,["Flow log",Lib.flowLog(cfg,dst.eni,p)]],nCheck,{drop:true,badge:{text:"✗ NACL "+deny.rule+" deny",tone:"deny"}},{read:{l4:p.proto==="icmp"?["type"]:["ports"]}});
      w.outcome="deny";
      return;
    }
    w.add(vpc.id,"nacl-in","NACL",acl.id+": inbound rule "+n.rule+" allows","Network ACLs are stateless: every packet is checked against the rules in number order and the first match applies (R13). "+Lib.naclRuleText(n)+" matches "+what(f)+" from "+f.srcIp+"."+
      (tgwN?" Before that, the TGW subnet's network ACL checked the packet leaving the TGW ENI (R15); it allows all, as AWS recommends for TGW subnets.":""),nFacts,nCheck,{},{read:{l4:p.proto==="icmp"?["type"]:["ports"]}});
    const s=Lib.sg(cfg,index,dst.sgs,"in",p,{tracked:f.reply&&f.tracked}), sgs=dst.sgs.map((g)=>index.sgs.get(g));
    const sFacts=[["Security groups",sgs.map((g)=>g.name+" ("+g.awsId+")").join(", ")],["Rule",s.rule],[EQ,"A stateful ACL on the server's vNIC: return traffic is allowed by the connection table."]];
    const sCheck=ck("aws ec2 describe-security-group-rules --filters Name=group-id,Values="+sgs.map((g)=>g.awsId).join(","),s.permit&&!s.tracked?"an ingress rule ("+s.rule.split(": ")[1]+")":s.tracked?"no rule is needed for a tracked response":"no ingress rule matches "+what(f)+" from "+f.srcIp);
    if (!s.permit) {
      w.add(vpc.id,"sg-in","SG",dst.name+": no security group rule allows it","Security groups allow only what a rule names; there is no deny rule, so no match means drop (R16).",[...sFacts,["Flow log",Lib.flowLog(cfg,dst.eni,p)]],sCheck,
        {drop:true,badge:{text:"✗ no SG rule",tone:"deny"}},{read:{l4:p.proto==="icmp"?["type"]:["ports"]}});
      w.outcome="deny";
      return;
    }
    w.add(vpc.id,"sg-in","SG",dst.name+": "+(s.tracked?"tracked response":"security group allows"),s.tracked?"Security groups are stateful: this packet answers a connection "+dst.name+" opened, so it is allowed whatever the inbound rules say (R16).":
      "Security groups are stateful (R16): "+s.rule+" allows the first packet, and the connection is tracked from now on, so the response needs no outbound rule.",sFacts,sCheck,{},{read:{l4:p.proto==="icmp"?["type"]:["ports"]}});
    w.add(vpc.id,"deliver","Deliver","Deliver to "+dst.name,"The VPC router hands the packet straight to "+dst.name+"'s network interface "+dst.eni+" ("+dst.mac+"). Nothing is broadcast and nobody ARPs across the VPC: the VPC already knows which ENI holds "+f.dstIp+" (≈ 9).",
      [["ENI",dst.eni+" · "+dst.mac+" · "+dst.ip],["Instance",dst.name+" ("+dst.awsId+")"],[EQ,"The server's access port: the default gateway rewrites the frame toward the server's MAC."]],
      ck("aws ec2 describe-network-interfaces --network-interface-ids "+dst.eni,"MacAddress "+dst.mac+", PrivateIpAddress "+dst.ip+", SourceDestCheck "+dst.srcDestCheck),{},
      {stack:[x.eth("VPC router MAC",dst.mac,["src"]),...x.inner(w.stack)],read:{eth:["dst"]}});
  }

  // ---- The transports, as AWS sees them ----
  function dxTransit(w,vif,dir) {
    const {cfg,index}=w, conn=index.dxcons.get(vif.connection), g=index.dxgws.get(vif.dxgw);
    const learned=dir==="in"?w.ctx.advertise.filter((a)=>a.path==="vif:"+vif.id).map((a)=>a.prefix):[];
    const toOnprem=advertised(cfg,index,w.ctx.faults).filter((a)=>a.path==="vif:"+vif.id).map((a)=>a.prefix);
    const assoc=g.associations.map((a)=>(index.tgws.get(a.to)??index.vgws.get(a.to)).name).join(", ");
    const facts=[["VIF",vif.awsId+" · "+vif.type+" · VLAN "+vif.vlan+" · MTU "+vif.mtu],["Connection",conn.name+" ("+conn.awsId+") · "+conn.bandwidth+" · "+conn.location],
      ["DXGW",g.name+" (ASN "+g.asn+"): a control-plane-only eBGP route server with its own ASN; toward on-prem it advertises the association's allowed prefixes ("+toOnprem.join(", ")+"); no VIF-to-VIF transit without SiteLink; never on the data path (R9, R10)"+
        (learned.length?". It passes on-prem's "+[...new Set(learned)].join(", ")+" to "+assoc:"")],
      ["Inside AWS","the packet travels in AWS's own encapsulation, which is not visible to customers (not modelled)"],
      [EQ,"A dot1q sub-interface on a carrier-neutral cross-connect with eBGP to the provider; the DXGW is a control-plane-only eBGP route server with its own ASN: it advertises routes and never forwards packets."]];
    const check=ck("aws directconnect describe-virtual-interfaces --virtual-interface-id "+vif.awsId,"vlan "+vif.vlan+", mtu "+vif.mtu+", virtualInterfaceState available, bgpPeers bgpStatus up, directConnectGatewayId "+g.awsId);
    return {facts,check,conn,g};
  }
  const tunnelOf=(cfg,index,conn,w)=>{const n=Lib.activeTunnel(cfg,index,conn.id,w.ctx.faults);return {n,t:conn.tunnels[n-1]};};

  // ---- On-prem → AWS: transit (DX or Internet), vpn-in, tgw-in/vgw-in, tgw-route, into the VPC ----
  function inbound(cfg,index,flow,ctx) {
    const w=walk(cfg,index,flow,ctx,ctx.arrival), f=flow, [kind,rest]=ctx.path.split(":");
    let gw;
    if (kind==="vif") {
      const vif=index.vifs.get(rest), d=dxTransit(w,vif,"in");
      w.add(Lib.node.dx(cfg,vif.connection),"transit","VIF "+vif.vlan,d.conn.name+": VLAN "+vif.vlan+" into AWS","The frame arrives on "+d.conn.name+" with VLAN "+vif.vlan+": AWS maps the tag to the "+vif.type+" virtual interface "+vif.awsId+" and removes the Ethernet header and the tag. "+
        d.g.name+", an eBGP route server with its own ASN, advertised "+f.dstIp+"'s network to on-prem and passes on-prem's prefixes to the gateway behind it; it never touches the packet (R9).",d.facts,d.check,{},{stack:x.inner(w.stack),read:{}});
      gw=d.g.associations.map((a)=>index.tgws.get(a.to)??index.vgws.get(a.to)).find(Boolean);
      if (index.tgws.has(gw.id)) {
        const att=gw.attachments.find((a)=>a.type==="dxgw"&&a.resource===d.g.id);
        return intoTgw(w,gw,att);
      }
      return intoVgw(w,gw,"private VIF "+vif.vlan+" via "+d.g.name);
    }
    const [vpnId,tn]=rest.split("/"), conn=index.vpns.get(vpnId), n=Number(tn.replace("tunnel","")), t=conn.tunnels[n-1], cgw=index.cgws.get(conn.cgw);
    w.add(Lib.node.inet,"transit","Internet","Internet: ESP "+cgw.ip+" → "+t.outside,"The encrypted packet crosses the Internet from the customer gateway "+cgw.ip+" to the AWS tunnel endpoint "+t.outside+" (tunnel "+n+" of "+conn.name+"), as ESP (protocol 50)"+(conn.natT?" in UDP 4500 (NAT-T)":"; no NAT on the path, so no UDP encapsulation")+".",
      [["Underlay",cgw.ip+" → "+t.outside+" · ESP"],["Tunnel",n+" of 2 · inside "+t.inside],[EQ,"The Internet underlay between two IPsec peers."]],
      ck("aws ec2 describe-vpn-connections --vpn-connection-ids "+conn.awsId+" --query \"VpnConnections[0].VgwTelemetry\"","Status UP for OutsideIpAddress "+t.outside+", AcceptedRouteCount per tunnel"),{},{read:{"outer-ip":["dst"]}});
    const other=conn.tunnels[2-n];
    w.add(Lib.node.vpn(cfg,conn.id),"vpn-in","IPsec",conn.name+": decrypt tunnel "+n,"The AWS endpoint "+t.outside+" finds the security association by its SPI, decrypts the packet and removes the ESP header and trailer. "+
      (w.ctx.faults.tunnels.has(conn.id+"/"+(3-n))?"Tunnel "+(3-n)+" ("+other.outside+") is down; this is the only one left.":"Both tunnels are up; "+(conn.attach.tgw?"with VPN ECMP the TGW spreads flows across them, and ":"")+"the twin draws tunnel "+n+" (≈ 13: which tunnel carries a given flow depends on the BGP attributes, ECMP hashing and the customer side).")+
      " "+(conn.routing==="bgp"?"BGP runs inside each tunnel ("+t.inside+").":"The connection uses static routes ("+conn.staticRoutes.join(", ")+")."),
      [["Tunnel",n+" · "+t.outside+" · inside "+t.inside],["IKE",conn.ike+" · "+conn.phase2],["Routing",conn.routing==="bgp"?"BGP":"static "+conn.staticRoutes.join(", ")],...ecmp(conn),[EQ,vtiEq(conn)]],
      ck("aws ec2 describe-vpn-connections --vpn-connection-ids "+conn.awsId+" --query \"VpnConnections[0].Options.TunnelOptions\"","OutsideIpAddress "+t.outside+", TunnelInsideCidr "+t.inside+", the IKE and phase 2 options"),{},
      {stack:x.inner(w.stack),read:{esp:["SPI"]}});
    if (conn.attach.tgw) {
      gw=index.tgws.get(conn.attach.tgw);
      return intoTgw(w,gw,gw.attachments.find((a)=>a.type==="vpn"&&a.resource===conn.id));
    }
    return intoVgw(w,index.vgws.get(conn.attach.vgw),conn.name+" tunnel "+n);
  }
  function intoTgw(w,tgw,att) {
    const {cfg,index,f}=w;
    if (!tgwIn(w,tgw,att,true)) return w.done();
    const out=tgwRoute(w,tgw,att);
    if (!out) return w.done();
    if (out.type!=="vpc") {
      w.add(tgw.id,"stop","Route table",tgw.name+": back out "+out.id,"The route sends the packet back toward on-prem: this walk follows traffic into a VPC.",[["Route",out.id]],ck("aws ec2 describe-transit-gateway-attachments --transit-gateway-attachment-ids "+out.awsId,"the attachment the route points to"));
      w.outcome="unsupported";
      return w.done();
    }
    const vpc=index.vpcs.get(out.resource), dst=index.instanceByIp(f.dstIp), dsn=dst&&index.subnets.get(dst.subnet);
    const eni=out.enis.find((e)=>index.subnets.get(e.subnet).az===dsn?.az)??out.enis[0], esn=index.subnets.get(eni.subnet);
    intoVpc(w,vpc,{rtb:index.routeTables.get(esn.routeTable),viaSubnet:esn.id,tgwEni:eni});
    return w.done();
  }
  function intoVgw(w,vgw,how) {
    const {cfg,index,f}=w, vpc=index.vpcs.get(vgw.vpc), dst=index.instanceByIp(f.dstIp);
    w.add(vgw.id,"vgw-in","VGW",vgw.name+": into "+vpc.name,"The packet arrives at "+vgw.name+" ("+vgw.awsId+", ASN "+vgw.asn+"), the gateway of "+vpc.name+", over the "+how+". A VGW has no route table you configure: it hands the packet to the VPC router.",
      [["VGW",vgw.name+" · "+vgw.awsId],["From",how],[EQ,"A PE's VRF interface toward one customer site: one gateway per VPC, routes only for that VPC."]],
      w.analyzer(vgw.awsId,ck("aws ec2 describe-vpn-gateways --vpn-gateway-ids "+vgw.awsId,"State available, VpcAttachments "+vpc.awsId+" attached")),{},{read:{ip:["dst"]}});
    const dsn=dst&&index.subnets.get(dst.subnet);
    intoVpc(w,vpc,{rtb:index.routeTables.get(dsn&&dsn.vpc===vpc.id?dsn.routeTable:index.vpcSubnets.get(vpc.id)[0].routeTable),viaSubnet:dsn&&dsn.vpc===vpc.id?dsn.id:null});
    return w.done();
  }

  // ---- AWS → on-prem: ingress (ENI), sg-out, nacl-out, vpc-route, then the TGW or the VGW, the transport ----
  function outbound(cfg,index,flow,ctx) {
    const src=index.instances.get(flow.source)??index.instanceByIp(flow.srcIp), sn=index.subnets.get(src.subnet), vpc=index.vpcs.get(sn.vpc), f=flow, p=pktOf(f);
    const w=walk(cfg,index,flow,ctx,[x.eth(src.mac,"VPC router MAC",["dst"]),x.ip(f),x.l4(f,src.mtu-40)]);
    const size=x.length(f), ec2=Lib.pathMtu(cfg,index,"ec2:"+src.id,{size,df:f.df});
    w.add(vpc.id,"ingress","ENI",src.name+": out of "+src.eni,src.name+" ("+src.ip+") sends "+what(f)+" to "+f.dstName+" ("+f.dstIp+"), "+size+" bytes"+(f.df?" with DF":"")+". It leaves on "+src.eni+" ("+src.mac+") toward the VPC router, its default gateway. "+
      "Source/destination check is on: "+src.name+" is the packet's source, so it passes (R22). EC2 allows "+src.mtu+"-byte packets inside the VPC; "+ec2.why,
      [["ENI",src.eni+" · "+src.mac+" · "+src.ip],["Source/destination check",src.srcDestCheck?"on (R22)":"off"],["MTU",src.mtu+" (EC2)"],
        [EQ,"The server's access port, routed: the first hop is the VPC router at the subnet's .1, a gateway that answers on every subnet."]],
      w.analyzer(src.awsId,null),{},{read:{ip:["src"]}});
    const s=Lib.sg(cfg,index,src.sgs,"out",p,{tracked:f.reply&&f.tracked}), sgs=src.sgs.map((g)=>index.sgs.get(g));
    const sFacts=[["Security groups",sgs.map((g)=>g.name+" ("+g.awsId+")").join(", ")],["Rule",s.rule],[EQ,"A stateful ACL on the server's vNIC: return traffic is allowed by the connection table."]];
    const sCheck=ck("aws ec2 describe-security-group-rules --filters Name=group-id,Values="+sgs.map((g)=>g.awsId).join(","),s.tracked?"no egress rule is needed for a tracked response":s.permit?"an egress rule ("+s.rule.split(": ")[1]+")":"no egress rule matches");
    if (!s.permit) {
      w.add(vpc.id,"sg-out","SG",src.name+": no egress rule allows it","Security groups allow only what a rule names; no egress rule matches "+what(f)+" to "+f.dstIp+" (R16).",[...sFacts,["Flow log",Lib.flowLog(cfg,src.eni,p)]],sCheck,
        {drop:true,badge:{text:"✗ no SG rule",tone:"deny"}},{read:{l4:p.proto==="icmp"?["type"]:["ports"]}});
      w.outcome="deny";
      return w.done();
    }
    w.add(vpc.id,"sg-out","SG",src.name+": "+(s.tracked?"tracked response":"egress allowed"),s.tracked?"Security groups are stateful: this packet answers a connection that came in through an allowed rule, so it leaves whatever the egress rules say (R16).":
      "The egress rule "+s.rule+" allows the first packet; the connection is tracked from now on (R16).",sFacts,sCheck,{},{read:{l4:p.proto==="icmp"?["type"]:["ports"]}});
    const n=Lib.nacl(cfg,index,sn.nacl,"out",p), acl=index.nacls.get(sn.nacl);
    const nFacts=[["NACL",acl.id+" ("+acl.awsId+") outbound"],["Rule",String(n.rule)],["Match",Lib.naclRuleText(n)],["Evaluated",n.evaluated.join(", ")],
      [EQ,"A stateless ACL on the subnet's SVI, first match by sequence number, implicit deny: a reply needs its own permit, like an ACL without 'established'."]];
    const nCheck=ck("aws ec2 describe-network-acls --filters Name=association.subnet-id,Values="+sn.awsId,"Entries with Egress true, RuleNumber "+n.rule+(n.rule==="*"?" (32767, the default deny)":"")+": "+Lib.naclRuleText(n));
    if (n.action==="deny") {
      w.add(vpc.id,"nacl-out","NACL",acl.id+": outbound "+(n.rule==="*"?"* deny":"rule "+n.rule+" denies"),"Network ACLs are stateless (R13): the security group let the "+(f.reply?"reply":"packet")+" out, but "+acl.id+" checks it again against its outbound rules, by destination and destination port. "+
        Lib.naclRuleText(n)+" is the first match for "+what(f)+" to "+f.dstIp+"."+(f.reply&&f.protocol==="TCP"?" A reply goes to the client's ephemeral port ("+f.dstPort+"): the outbound rules must allow the client's range (Linux 32768-61000, Windows 49152-65535, NAT gateway and ELB 1024-65535), not only 443.":""),
        [...nFacts,["Flow log",Lib.flowLog(cfg,src.eni,p)]],nCheck,{drop:true,badge:{text:"✗ NACL "+n.rule+" deny",tone:"deny"}},{read:{l4:p.proto==="icmp"?["type"]:["ports"]}});
      w.outcome="deny";
      return w.done();
    }
    w.add(vpc.id,"nacl-out","NACL",acl.id+": outbound rule "+n.rule+" allows","Network ACLs are stateless (R13): the outbound rules check every packet, replies too. "+Lib.naclRuleText(n)+" matches "+what(f)+" to "+f.dstIp+".",nFacts,nCheck,{},{read:{l4:p.proto==="icmp"?["type"]:["ports"]}});
    const rtb=index.routeTables.get(sn.routeTable), r=Lib.vpcRoute(cfg,index,rtb.id,f.dstIp,w.ctx);
    const rFacts=[["Route table",rtb.id+" ("+rtb.awsId+") of "+sn.id],["Route",r.route?(r.route.prefix+" → "+r.route.target+(r.route.origin==="propagated"?" (propagated, "+Lib.sourceName[r.route.source]+")":r.route.origin==="local"?"":" ("+r.route.origin+")")):"none"],
      ["Candidates",r.candidates.map((c)=>c.prefix+" → "+c.target+(c.source?" ("+Lib.sourceName[c.source]+")":c.origin==="local"?"":" ("+c.origin+")")).join(" · ")||"none"],["Why",r.why],
      [EQ,"The default gateway at "+sn.cidr.split("/")[0].replace(/\d+$/,(m)=>String(Number(m)+1))+" that every subnet has; it is distributed, never a box you can log in to."]];
    const rCheck=ck("aws ec2 describe-route-tables --filters Name=association.subnet-id,Values="+sn.awsId,r.route?"the route "+r.route.prefix+" → "+(r.route.target==="local"?"local":r.route.target)+(r.route.origin==="propagated"?" with Origin EnableVgwRoutePropagation":""):"no route covers "+f.dstIp);
    const noL2={stack:x.inner(w.stack),read:{ip:["dst"]}};
    if (!r.route||r.route.target==="local") {
      w.add(vpc.id,"stop","Route",vpc.name+": "+(r.route?"the local route wins":"no route to "+f.dstIp),r.route?r.why+" "+f.dstIp+" is inside "+vpc.name+"'s own CIDR, but no instance has it: whatever on-prem advertises for that address, the VPC never sends it out (R2).":r.why,rFacts,rCheck,{},noL2);
      w.outcome="unreachable";
      return w.done();
    }
    w.add(vpc.id,"vpc-route","Route",vpc.name+": "+r.route.prefix+" → "+r.route.target,r.why+" The VPC router sends the packet to "+gwName(index,r.route.target)+".",rFacts,rCheck,{},noL2);
    const tgw=index.tgws.get(r.route.target);
    if (tgw) {
      const att=tgw.attachments.find((a)=>a.type==="vpc"&&a.resource===vpc.id);
      if (!tgwIn(w,tgw,att,false)) return w.done();
      const out=tgwRoute(w,tgw,att);
      if (!out) return w.done();
      if (out.type==="dxgw") {
        const vif=cfg.dx.vifs.find((v)=>v.dxgw===out.resource&&Lib.vifUp(index,v.id,w.ctx.faults));
        return dxOut(w,vif);
      }
      if (out.type==="vpn") return vpnOut(w,index.vpns.get(out.resource));
      w.add(tgw.id,"stop","Route table",tgw.name+": to another VPC","The route leads to another VPC: the Multi-VPC flavor walks that.",[["Route",out.id]],ck("aws ec2 describe-transit-gateway-attachments --transit-gateway-attachment-ids "+out.awsId,"the attachment the route points to"));
      w.outcome="unsupported";
      return w.done();
    }
    const vgw=index.vgws.get(r.route.target);
    if (vgw) {
      const d=Lib.vgwSelect(cfg,index,vgw.id,f.dstIp,w.ctx), via=d.path.startsWith("vif:")?index.vifs.get(d.path.slice(4)):index.vpns.get(d.path.slice(4));
      w.add(vgw.id,"vgw-out","VGW",vgw.name+": "+(d.route.source==="dx"?"Direct Connect":"VPN")+" for "+d.route.prefix,d.why+" "+vgw.name+" sends the packet "+(d.route.source==="dx"?"over the private VIF "+via.vlan+".":"into "+via.name+"."),
        [["Route",d.route.prefix+" via "+(d.route.source==="dx"?"VIF "+via.vlan+" ("+via.awsId+")":via.name+" ("+via.awsId+")")],["Candidates",d.candidates.map((c)=>c.prefix+" "+Lib.sourceName[c.source]).join(" · ")],["Why",d.why],
          [EQ,"A PE choosing between two uplinks to the same site by a fixed preference, not by BGP attributes: Direct Connect BGP, then VPN static, then VPN BGP."]],
        ck("aws ec2 describe-route-tables --route-table-ids "+rtb.awsId+" · aws ec2 describe-vpn-gateways --vpn-gateway-ids "+vgw.awsId,"the propagated route "+d.route.prefix+" (Origin EnableVgwRoutePropagation, GatewayId "+vgw.awsId+"); the VGW attached to "+vpc.awsId),
        d.candidates.length>1?{badge:{text:(d.route.source==="dx"?"DX BGP":"VPN static")+" wins",tone:"permit"}}:{},{read:{ip:["dst"]}});
      return d.route.source==="dx"?dxOut(w,via):vpnOut(w,via);
    }
    w.add(vpc.id,"stop","Route",vpc.name+": route to "+r.route.target,"The route points to "+r.route.target+", which this flavor does not walk.",rFacts,rCheck);
    w.outcome="unsupported";
    return w.done();
  }
  function dxOut(w,vif) {
    const {cfg,index}=w, d=dxTransit(w,vif,"out");
    w.add(Lib.node.dx(cfg,vif.connection),"transit","VIF "+vif.vlan,d.conn.name+": VLAN "+vif.vlan+" to on-prem","AWS sends the packet out of the "+vif.type+" virtual interface "+vif.awsId+" on "+d.conn.name+": an Ethernet frame with 802.1Q tag "+vif.vlan+" toward the customer router "+vif.customerIp.split("/")[0]+".",
      d.facts,d.check,{},{stack:[x.eth("AWS VIF MAC","customer router MAC",["src","dst"]),x.dot1q(vif.vlan),...x.inner(w.stack)],read:{}});
    return w.done({exit:{path:"vif:"+vif.id,packet:w.stack}});
  }
  function vpnOut(w,conn) {
    const {cfg,index,f}=w, {n,t}=tunnelOf(cfg,index,conn,w), cgw=index.cgws.get(conn.cgw), at=Lib.node.vpn(cfg,conn.id);
    const z=Lib.espSize(conn.phase2,x.length(f));
    w.add(at,"vpn-out","IPsec",conn.name+": encrypt on tunnel "+n,"The AWS endpoint "+t.outside+" encrypts the packet into tunnel "+n+" toward the customer gateway "+cgw.ip+": ESP in tunnel mode, "+conn.phase2+", "+z.outer+" bytes on the wire. "+
      (w.ctx.faults.tunnels.has(conn.id+"/"+(3-n))?"Tunnel "+(3-n)+" is down.":"Both tunnels are up; "+(conn.attach.tgw?"with VPN ECMP the TGW spreads flows across them, and ":"")+"the twin draws tunnel "+n+" (≈ 13).")+(conn.attach.vgw?" MSS clamping on the VGW side is not modelled (≈).":""),
      [["Tunnel",n+" · "+t.outside+" → "+cgw.ip+" · inside "+t.inside],["ESP",conn.phase2+" · "+z.outer+" bytes outer"],...ecmp(conn),[EQ,vtiEq(conn)]],
      ck("aws ec2 describe-vpn-connections --vpn-connection-ids "+conn.awsId+" --query \"VpnConnections[0].Options.TunnelOptions\"","OutsideIpAddress "+t.outside+", TunnelInsideCidr "+t.inside),{badge:{text:"→ Tunnel "+n,tone:"permit"}},
      {stack:x.esp(w.stack,t.outside,cgw.ip,conn.phase2,Lib.spi(t.outside,cgw.ip)),read:{ip:["length"]}});
    w.add(Lib.node.inet,"transit","Internet","Internet: ESP "+t.outside+" → "+cgw.ip,"The ESP packet crosses the Internet to the customer gateway "+cgw.ip+".",[["Underlay",t.outside+" → "+cgw.ip+" · ESP"],[EQ,"The Internet underlay between two IPsec peers."]],
      ck("aws ec2 describe-vpn-connections --vpn-connection-ids "+conn.awsId+" --query \"VpnConnections[0].VgwTelemetry\"","Status UP for OutsideIpAddress "+t.outside),{},{read:{"outer-ip":["dst"]}});
    return w.done({exit:{path:"vpn:"+conn.id+"/tunnel"+n,packet:w.stack}});
  }

  return {advertised,inbound,outbound};
})();

if (typeof module!=="undefined") module.exports=AwsCloud;
