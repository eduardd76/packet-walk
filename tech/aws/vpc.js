"use strict";
// The Inside-the-VPC flavor: one packet inside VPC-App or between it and the Internet. The internet gateway's one-to-one NAT (R20),
// the public NAT gateway (R21: SNAT to its private address, then the IGW to its Elastic IP; no inbound connections; 350 s idle → RST),
// three tiers whose security groups reference security groups, NACL rule order (R13), two instances of one subnet (no NACL, R14;
// the VPC answers ARP, ≈ 9), and an appliance behind the source/destination check (R22). Every decision is AwsLib's.
// Step IDs: ingress, igw-nat, vpc-route, nacl-in, sg-in, deliver (from the Internet); ingress, sg-out, nacl-out, vpc-route, then
// nacl-in, sg-in, deliver (local) | igw-nat, deliver (IGW) | nacl-in, natgw, vpc-route-2, nacl-out-2, igw-nat, deliver (NAT gateway)
// | srcdst (appliance); same subnet: ingress, arp, sg-out, sg-in, deliver; stop where nothing answers.
const AwsVpc = (() => {
  const Flavors = typeof AwsFlavors!=="undefined" ? AwsFlavors : require("./flavors.js");
  const Lib = typeof AwsLib!=="undefined" ? AwsLib : require("./lib.js");
  const {x}=Lib;
  const EQ="On-prem equivalent";
  const ck=(cmd,why,approx=false)=>({on:"AWS CLI",cmd,why,approx});
  const LEGS={inet:{label:"Internet",color:"#b28cff"},aws:{label:"VPC",color:"#5fc9b0"}};
  const gwOf=(sn)=>sn.cidr.split("/")[0].replace(/\d+$/,(n)=>String(Number(n)+1));
  const noCtx={advertise:[],faults:Lib.faults()};

  // An endpoint: an instance, a NAT gateway (its Elastic IP from the Internet), an Internet host, or an outside address (ext).
  function endpoint(cfg,index,id,flow) {
    if (id==="ext") {
      const i=index.instanceByIp(flow.externalIp);
      return i?{side:"vpc",id:i.id,ip:i.ip,name:i.name,inst:i}:{side:index.vpcOf(flow.externalIp)?"vpc":"outside",id,ip:flow.externalIp,name:flow.externalIp};
    }
    const i=index.instances.get(id), n=index.natGateways.get(id), h=index.internetHosts.get(id);
    if (i) return {side:"vpc",id,ip:i.ip,name:i.name,inst:i};
    if (n) return {side:"nat",id,ip:n.ip,pub:n.eip,name:n.name,nat:n};
    if (h) return {side:"internet",id,ip:h.ip,name:h.name};
    throw new Error("Unknown endpoint "+id+" for the Inside-the-VPC walk.");
  }
  // The packet as it is now (after any translation): what NACLs, security groups and flow logs see.
  const cur=(w)=>{
    const ports=String(x.get(w.stack,"l4","ports")??"").split(" → ").map(Number);
    return {src:x.get(w.stack,"ip","src"),dst:x.get(w.stack,"ip","dst"),proto:w.f.protocol.toLowerCase(),sport:ports[0],dport:ports[1],bytes:x.length(w.f)};
  };
  const what=(p)=>p.proto.toUpperCase()+" "+p.sport+" → "+p.dport;
  const l4read=(p)=>({l4:p.proto==="icmp"?["type"]:["ports"]});

  function walk(cfg,index,f,arrival) {
    const w={cfg,index,f,steps:[],stack:arrival,outcome:"deliver",first:true,path:null,translation:null};
    w.add=(at,id,label,title,detail,facts,check,extra={},change={})=>{ if (change.stack) w.stack=change.stack; w.steps.push({id,label,title,at,detail,facts,check,...extra,x:change}); };
    // The first step on an AWS component: Reachability Analyzer, the AWS packet-tracer (R26), for this flavor's TCP/UDP walks.
    w.analyzer=(fallback,{source,sourceIp,dest,destIp})=>{
      if (!w.first) return fallback;
      w.first=false;
      const proto=f.protocol==="UDP"?"udp":"tcp";
      return ck("aws ec2 create-network-insights-path --source "+source+(sourceIp?" --source-ip "+sourceIp:"")+(dest?" --destination "+dest:"")+(destIp?" --destination-ip "+destIp:"")+
        " --protocol "+proto+" --destination-port "+f.dstPort+" · aws ec2 start-network-insights-analysis --network-insights-path-id nip-…",
        "Reachability Analyzer is the AWS packet-tracer: it reads the configuration along the path (route tables, network ACLs, security groups, gateways) and names the component that blocks (R26). "+
        "It analyses configuration, not live state: it cannot see a NAT gateway's idle timeout. On the live account the step's own command is: "+fallback.cmd);
    };
    w.done=()=>({steps:Lib.stacks(w.steps,arrival),outcome:w.outcome});
    return w;
  }

  // ---- Network ACLs (R13, R14) and security groups (R16), as the walk meets them ----
  function naclStep(w,id,sn,dir,eni) {
    const {cfg,index,f}=w, p=cur(w), n=Lib.nacl(cfg,index,sn.nacl,dir,p), acl=index.nacls.get(sn.nacl), inb=dir==="in";
    const facts=[["NACL",acl.id+" ("+acl.awsId+") "+(inb?"inbound":"outbound")+" of "+sn.id],["Rule",String(n.rule)],["Match",Lib.naclRuleText(n)],["Evaluated",n.evaluated.join(", ")],
      [EQ,"A stateless ACL on the subnet's SVI, first match by sequence number, implicit deny: "+(inb?"inbound":"outbound")+" traffic is checked on its own, like an ACL without 'established'."]];
    const check=ck("aws ec2 describe-network-acls --filters Name=association.subnet-id,Values="+sn.awsId,"Entries with Egress "+!inb+", RuleNumber "+n.rule+(n.rule==="*"?" (32767, the default deny)":"")+": "+Lib.naclRuleText(n));
    const lead="Network ACLs are stateless (R13): "+acl.id+" checks every packet "+(inb?"entering":"leaving")+" "+sn.id+" against its "+(inb?"inbound":"outbound")+" rules in number order, and the first match applies. ";
    if (n.action==="deny") {
      const earlier=n.rule!=="*"&&(inb?acl.inbound:acl.outbound).some((r)=>r.rule>n.rule&&r.action==="allow"&&Lib.covers(r.cidr,inb?p.src:p.dst));
      w.add(w.at,id,"NACL",acl.id+": "+(n.rule==="*"?"* deny":"rule "+n.rule+" denies"),lead+Lib.naclRuleText(n)+" matches "+what(p)+(inb?" from "+p.src:" to "+p.dst)+"."+
        (earlier?" A later rule would allow it, but evaluation stops at the first match: order the deny before the allow, as here, or it never takes effect.":""),
        [...facts,["Flow log",Lib.flowLog(cfg,eni,p)]],check,{drop:true,badge:{text:"✗ NACL "+n.rule+" deny",tone:"deny"}},{read:l4read(p)});
      w.outcome="deny";
      return false;
    }
    w.add(w.at,id,"NACL",acl.id+": "+(inb?"inbound":"outbound")+" rule "+n.rule+" allows",lead+Lib.naclRuleText(n)+" matches "+what(p)+(inb?" from "+p.src:" to "+p.dst)+".",facts,check,{},{read:l4read(p)});
    return true;
  }
  function sgStep(w,id,inst,dir,tracked) {
    const {cfg,index}=w, p=cur(w), inb=dir==="in", s=Lib.sg(cfg,index,inst.sgs,dir,p,{tracked}), sgs=inst.sgs.map((g)=>index.sgs.get(g));
    const ref=!s.tracked&&s.permit&&/ from sg-| to sg-/.test(s.rule);
    const facts=[["Security groups",sgs.map((g)=>g.name+" ("+g.awsId+")").join(", ")],["Rule",s.rule],
      ...(ref?[["Reference",s.rule.split(inb?" from ":" to ")[1]+" names a security group: any ENI that carries it matches, by its private address (no CIDR to maintain)"]]:[]),
      [EQ,"A stateful ACL on the server's vNIC: return traffic is allowed by the connection table"+(ref?"; a rule that names a security group is an object-group of every server that carries it.":".")]];
    const check=ck("aws ec2 describe-security-group-rules --filters Name=group-id,Values="+sgs.map((g)=>g.awsId).join(","),s.tracked?"no "+(inb?"ingress":"egress")+" rule is needed for a tracked response":
      s.permit?"an "+(inb?"ingress":"egress")+" rule ("+s.rule.split(": ")[1]+")"+(ref?": ReferencedGroupInfo.GroupId names the group":""):"no "+(inb?"ingress":"egress")+" rule matches "+what(p)+(inb?" from "+p.src:" to "+p.dst));
    if (!s.permit) {
      w.add(w.at,id,"SG",inst.name+": no security group rule allows it","Security groups allow only what a rule names; there is no deny rule, so no match means drop (R16). "+sgs.map((g)=>g.name).join(", ")+" has no "+(inb?"inbound":"outbound")+" rule for "+what(p)+(inb?" from "+p.src:" to "+p.dst)+".",
        [...facts,["Flow log",Lib.flowLog(cfg,inst.eni,p)]],check,{drop:true,badge:{text:"✗ no SG rule",tone:"deny"}},{read:l4read(p)});
      w.outcome="deny";
      return false;
    }
    w.add(w.at,id,"SG",inst.name+": "+(s.tracked?"tracked response":inb?"security group allows":"egress allowed"),s.tracked?"Security groups are stateful: this packet answers a connection that an allowed rule opened, so it passes whatever the "+(inb?"inbound":"outbound")+" rules say (R16).":
      "Security groups are stateful (R16): "+s.rule+" allows the first packet, and the connection is tracked from now on, so the response needs no rule of its own."+(ref?" The rule names a security group, not an address: "+p[inb?"src":"dst"]+" matches because its network interface carries that group.":""),
      facts,check,{},{read:l4read(p)});
    return true;
  }
  function deliverInst(w,inst,keepEth) {
    const p=cur(w);
    w.add(w.at,"deliver","Deliver","Deliver to "+inst.name,(keepEth?"The frame goes straight to ":"The VPC router hands the packet to ")+inst.name+"'s network interface "+inst.eni+" ("+inst.mac+"). Nothing is flooded: the VPC knows which ENI holds "+p.dst+" (≈ 9).",
      [["ENI",inst.eni+" · "+inst.mac+" · "+inst.ip],["Instance",inst.name+" ("+inst.awsId+")"],[EQ,"The server's access port: the default gateway rewrites the frame toward the server's MAC."]],
      ck("aws ec2 describe-network-interfaces --network-interface-ids "+inst.eni,"MacAddress "+inst.mac+", PrivateIpAddress "+inst.ip+", SourceDestCheck "+inst.srcDestCheck),{},
      keepEth?{read:{eth:["dst"]}}:{stack:[x.eth("VPC router MAC",inst.mac,["src"]),...x.inner(w.stack)],read:{eth:["dst"]}});
  }
  // vpc-route: the route table of the subnet the packet is in (the destination's when it comes from the IGW: no gateway route table).
  function routeStep(w,id,sn,{fromIgw}={}) {
    const {cfg,index}=w, p=cur(w), rtb=index.routeTables.get(sn.routeTable), r=Lib.vpcRoute(cfg,index,rtb.id,p.dst,noCtx), vpc=index.vpcs.get(sn.vpc);
    // The same form as the Hybrid flavor's candidates: propagated routes name their source, others their origin.
    const text=(c)=>c.prefix+" → "+c.target+(c.source?" ("+Lib.sourceName[c.source]+")":c.origin==="local"?"":" ("+c.origin+")");
    if (fromIgw) {
      const local=r.candidates.find((c)=>c.origin==="local");
      w.add(w.at,id,"Route",vpc.name+": "+(local?local.prefix+" local":"no route"),"No route table is associated with "+fromIgw.name+" (no ingress routing), so the VPC's local route "+vpc.cidr+" delivers "+p.dst+" inside the VPC (R1).",
        [["Route table","none associated with "+fromIgw.name+" (no ingress routing)"],["Route",vpc.cidr+" → local"],["Why","The local route covers every address of the VPC CIDR."],[EQ,"The inside interface of the edge router: a connected route to the subnet behind it."]],
        ck("aws ec2 describe-route-tables --filters Name=association.gateway-id,Values="+fromIgw.awsId,"no route table returned: the internet gateway has no edge association, so the local route delivers"),{},{read:{ip:["dst"]}});
      return {target:"local"};
    }
    const facts=[["Route table",rtb.id+" ("+rtb.awsId+") of "+sn.id],["Route",r.route?text(r.route):"none"],["Candidates",r.candidates.map(text).join(" · ")||"none"],["Why",r.why],
      [EQ,"The default gateway at "+gwOf(sn)+" that every subnet has; it is distributed, never a box you can log in to."]];
    const check=ck("aws ec2 describe-route-tables --filters Name=association.subnet-id,Values="+sn.awsId,r.route?"the route "+r.route.prefix+" → "+(r.route.target==="local"?"local":r.route.target):"no route covers "+p.dst);
    if (!r.route) {
      w.add(w.at,"stop","Route",vpc.name+": no route to "+p.dst,r.why,facts,check);
      w.outcome="unreachable";
      return null;
    }
    const to=r.route.target==="local"?null:index.igws.get(r.route.target)??index.natGateways.get(r.route.target)??index.instances.get(r.route.target)??index.tgws.get(r.route.target)??index.vgws.get(r.route.target);
    w.add(w.at,id,"Route",vpc.name+": "+r.route.prefix+" → "+r.route.target,r.why+(to?" The VPC router sends the packet to "+to.name+" ("+to.awsId+").":""),facts,check,{},{stack:x.inner(w.stack),read:{ip:["dst"]}});
    return r.route;
  }
  // igw-nat: the internet gateway's one-to-one NAT (R20), in either direction.
  function igwStep(w,igw,dir,analyzer) {
    const {cfg,index}=w, p=cur(w), d=Lib.igwNat(cfg,index,igw.id,dir,dir==="in"?p.dst:p.src), vpc=index.vpcs.get(igw.vpc);
    const facts=[["Internet gateway",igw.name+" ("+igw.awsId+") attached to "+vpc.name]];
    const eq=[EQ,"Static one-to-one NAT on the edge router (an inside-local address mapped to an inside-global one), with no filtering of its own: the internet gateway applies no ACL."];
    let check=(w.first&&analyzer?w.analyzer:(c)=>c)(ck("aws ec2 describe-internet-gateways --internet-gateway-ids "+igw.awsId,"Attachments: VpcId "+vpc.awsId+", State available"),analyzer??{});
    // A NAT gateway is not a supported Reachability Analyzer destination, and the analyzer does not model "no unsolicited inbound" (≈).
    if (dir==="in"&&d.nat&&/network-insights/.test(check.cmd)) check={...check,approx:true,why:"≈ A NAT gateway is not a supported destination for Reachability Analyzer, which also does not model that a NAT gateway refuses unsolicited inbound connections: the analysis to "+d.from+" is indicative only. "+check.why};
    if (!d.to) {
      w.add(igw.id,"igw-nat","NAT 1:1",igw.name+": no public address for "+(dir==="in"?p.dst:p.src),d.why+(dir==="out"?" Reachability Analyzer flags the missing public IP: it is the documented way to locate this drop, since no flow log sees it.":""),[...facts,["Translation","none"],["Why",d.why],
        ["Flow log",dir==="out"?Lib.flowLog(cfg,index.instanceByIp(p.src)?.eni??"eni-…",p,"ACCEPT")+" · the record on the instance's ENI says ACCEPT (the packet left it); the internet gateway keeps no flow log, so the loss shows only as replies that never come (≈)":"none: the packet never reaches a network interface in the VPC"],eq],
        check,{drop:true,badge:{text:"✗ no public IP",tone:"deny"}},{read:{ip:[dir==="in"?"dst":"src"]}});
      w.outcome="unreachable";
      return null;
    }
    const tr=(dir==="in"?"destination ":"source ")+d.from+" → "+d.to+(d.nat?dir==="in"?" (the NAT gateway's private address)":" (the NAT gateway's Elastic IP)":" (one-to-one)");
    w.translation=[w.translation,tr].filter(Boolean).join(" · ");
    w.add(igw.id,"igw-nat","NAT 1:1",igw.name+": "+d.from+" → "+d.to,d.why+(dir==="in"?" The packet enters "+vpc.name+".":" The packet leaves for the Internet."),[...facts,["Translation",tr],["MTU","1500 through an internet gateway (R24), whatever the instance's 9001"],
        ["MSS","an instance with a 9001-byte interface offers MSS 8961 in its SYN; the far end's MSS 1460 caps the segments it receives; allow ICMP type 3 code 4 (Fragmentation Needed) in network ACLs and security groups so PMTUD works for the rest"],eq],check,{badge:{text:d.from+" → "+d.to,tone:"rewrite"}},
      {stack:x.set(w.stack,"ip",dir==="in"?"dst":"src",d.to),read:{ip:[dir==="in"?"dst":"src"]}});
    return d;
  }
  function deliverNet(w,dst) {
    const {cfg,index}=w, p=cur(w), nat=(cfg.natGateways??[]).find((n)=>n.eip===p.src);
    w.add("inet","deliver","Internet","Internet: "+p.src+" → "+dst.name,"The packet crosses the Internet to "+dst.name+" ("+p.dst+"). "+dst.name+" sees the source "+p.src+(nat?", "+nat.name+"'s Elastic IP: every instance behind the NAT gateway shares it.":", the instance's public address."),
      [["Source seen by the server",p.src],[EQ,"The Internet beyond your edge router: the far end sees only your translated address."]],
      nat?ck("aws ec2 describe-addresses --public-ips "+p.src,"AllocationId "+nat.allocation+", NetworkInterfaceId "+nat.eni+", PrivateIpAddress "+nat.ip):
        ck("aws ec2 describe-network-interfaces --filters Name=association.public-ip,Values="+p.src,"Association.PublicIp "+p.src+" on the instance's network interface"),{},{read:{ip:["src"]}});
  }

  // ---- The walks ----
  function fromInternet(w,src,dst,vpc,igw) {
    const {cfg,index,f}=w, p=cur(w);
    w.add("inet","ingress","Internet",src.name+" → "+f.dstIp,src.name+" ("+src.ip+") sends "+what(p)+" to "+f.dstIp+", the public address of "+dst.name+". The Internet routes it to AWS, and the internet gateway of "+vpc.name+" receives it.",
      [["Source",src.name+" · "+src.ip],["Destination",f.dstIp+" (public: "+dst.name+")"],[EQ,"A host on the Internet reaching your public address: the outside of your edge router."]],
      dst.nat?ck("aws ec2 describe-addresses --public-ips "+f.dstIp,"AllocationId "+dst.nat.allocation+", NetworkInterfaceId "+dst.nat.eni+", PrivateIpAddress "+dst.nat.ip+": the Elastic IP belongs to "+dst.name):
        ck("aws ec2 describe-network-interfaces --filters Name=association.public-ip,Values="+f.dstIp,"the network interface "+(dst.inst?.eni??"")+" with Association.PublicIp "+f.dstIp),{},{read:{ip:["dst"]}});
    if (!igw) { w.add("inet","stop","No gateway",vpc.name+" has no internet gateway","Nothing in "+vpc.name+" is reachable from the Internet.",[[EQ,"A site without an Internet edge."]],ck("aws ec2 describe-internet-gateways --filters Name=attachment.vpc-id,Values="+vpc.awsId,"no internet gateway attached")); w.outcome="unreachable"; return; }
    w.at=vpc.id;
    const d=igwStep(w,igw,"in",{source:igw.awsId,sourceIp:src.ip,...(dst.inst?{dest:dst.inst.awsId}:{destIp:f.dstIp})});
    if (!d) return;
    const tsn=index.subnetOf(d.to);
    routeStep(w,"vpc-route",tsn,{fromIgw:igw});
    if (d.nat) {
      w.path="Internet gateway → NAT gateway";
      if (!naclStep(w,"nacl-in",tsn,"in",d.nat.eni)) return;
      const g=Lib.natgw(cfg,index,d.nat.id,cur(w),{inbound:true});
      w.add(d.nat.id,"stop","No inbound",d.nat.name+": unsolicited connection dropped",g.why+" The network ACL let the packet in, so the VPC flow log on the NAT gateway's network interface records it as ACCEPT, yet nothing answers: the NAT gateway itself drops it. To publish a server, give it a public address or put a load balancer in front of it.",
        [["NAT gateway",d.nat.name+" ("+d.nat.awsId+") · "+d.nat.ip+" · Elastic IP "+d.nat.eip],["Flow log",Lib.flowLog(cfg,d.nat.eni,cur(w),"ACCEPT")+" · ACCEPT because the network ACL allowed it; the NAT gateway drops unsolicited traffic all the same"],
          ["Source","https://repost.aws/knowledge-center/vpc-analyze-inbound-traffic-nat-gateway (flow logs record inbound traffic to a public NAT gateway as ACCEPT when the network ACL allows it; the NAT gateway drops it)"],
          [EQ,"PAT (overload) on an edge router: without a static translation, nothing outside can open a connection inward."]],
        ck("aws logs start-query --log-group-name <flow-log-group> --start-time <start> --end-time <end> --query-string \"filter (dstAddr like '"+d.nat.ip+"' and srcAddr like '"+src.ip+"') | stats sum(bytes) as bytesTransferred by srcAddr, dstAddr\"",
          "the knowledge-center check: traffic from "+src.ip+" reaches only the NAT gateway's private address "+d.nat.ip+", never an instance behind it, so it was unsolicited and dropped (aws ec2 describe-nat-gateways shows ConnectivityType public)"),
        {drop:true,badge:{text:"✗ no inbound",tone:"deny"}},{read:{ip:["dst"]}});
      w.outcome="deny";
      return;
    }
    w.path="Internet gateway (one-to-one NAT)";
    const inst=d.inst, sn=index.subnets.get(inst.subnet);
    if (!naclStep(w,"nacl-in",sn,"in",inst.eni)) return;
    if (!sgStep(w,"sg-in",inst,"in",false)) return;
    deliverInst(w,inst);
  }

  function fromInstance(w,src,dst,vpc,igw,tracked) {
    const {cfg,index,f}=w, sn=index.subnets.get(src.inst.subnet), s=src.inst, p=cur(w);
    w.at=vpc.id;
    const dInst=index.instanceByIp(f.dstIp), same=dInst&&dInst.subnet===s.subnet;
    const toNet=dst.side==="internet"||dst.side==="outside";
    const an=dInst?{source:s.awsId,dest:dInst.awsId}:toNet&&!dst.inst&&igw&&dst.side==="internet"?{source:s.awsId,dest:igw.awsId,destIp:f.dstIp}:{source:s.awsId,destIp:f.dstIp};
    w.add(vpc.id,"ingress","ENI",s.name+": out of "+s.eni,s.name+" ("+s.ip+") sends "+what(p)+" to "+f.dstName+" ("+f.dstIp+")"+(f.idle?", in a connection that has been idle for more than 350 seconds":"")+". It leaves on "+s.eni+" ("+s.mac+"). "+
      "Source/destination check is "+(s.srcDestCheck?"on: "+s.name+" is the packet's source, so it passes (R22).":"off."),
      [["ENI",s.eni+" · "+s.mac+" · "+s.ip],["Subnet",sn.id+" ("+sn.cidr+", "+sn.az+")"],["Source/destination check",s.srcDestCheck?"on (R22)":"off"],
        [EQ,"The server's access port, routed: the first hop is the VPC router at "+gwOf(sn)+", a gateway that answers on every subnet."]],
      w.analyzer(ck("aws ec2 describe-network-interfaces --network-interface-ids "+s.eni,"PrivateIpAddress "+s.ip+", SubnetId "+sn.awsId+", SourceDestCheck "+s.srcDestCheck),an),{},{read:{ip:["src"]}});
    if (same) {
      // R14: no NACL between two instances of one subnet; the VPC answers ARP for the neighbour (≈ 9).
      w.path="Same subnet";
      w.add(vpc.id,"arp","ARP",s.name+": ARP for "+dInst.ip,dInst.ip+" is in "+s.name+"'s own subnet ("+sn.cidr+"), so "+s.name+" ARPs for it instead of sending to the gateway. The VPC answers with "+dInst.name+"'s MAC "+dInst.mac+" itself: nothing is broadcast to the other instances (≈ 9: the mapping service is described in AWS talks, not in the user guide). "+
        "Network ACLs do not filter traffic between two instances of the same subnet (R14): AWS's user guide says network ACLs \"evaluate the rules when traffic enters and leaves the subnet, not as it is routed within a subnet\" (https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html). Only the two security groups filter it.",
        [["ARP",dInst.ip+" is at "+dInst.mac+" (answered by the VPC, ≈)"],["NACL","not evaluated: same subnet "+sn.id+" (R14)"],[EQ,"Two hosts on one VLAN: ARP, then a frame switched straight to the neighbour, without any SVI ACL in the path; but no flooding, the VPC answers the ARP itself."]],
        ck("aws ec2 describe-network-interfaces --filters Name=addresses.private-ip-address,Values="+dInst.ip,"the network interface "+dInst.eni+" with MacAddress "+dInst.mac),{},
        {stack:[x.eth(s.mac,dInst.mac),...x.inner(w.stack)],read:{eth:["dst"]}});
      if (!sgStep(w,"sg-out",s,"out",tracked)) return;
      if (!sgStep(w,"sg-in",dInst,"in",tracked)) return;
      deliverInst(w,dInst,true);
      return;
    }
    if (!sgStep(w,"sg-out",s,"out",tracked)) return;
    if (!naclStep(w,"nacl-out",sn,"out",s.eni)) return;
    const r=routeStep(w,"vpc-route",sn);
    if (!r) return;
    if (r.target==="local") {
      w.path="VPC local route";
      if (!dInst) { w.add(vpc.id,"stop","No host",vpc.name+": nothing answers "+f.dstIp,"The local route covers "+f.dstIp+", but no network interface in "+vpc.name+" has it.",[[EQ,"A connected subnet without that host: ARP never resolves."]],ck("aws ec2 describe-network-interfaces --filters Name=addresses.private-ip-address,Values="+f.dstIp,"no network interface")); w.outcome="unreachable"; return; }
      const dsn=index.subnets.get(dInst.subnet);
      if (!naclStep(w,"nacl-in",dsn,"in",dInst.eni)) return;
      if (!sgStep(w,"sg-in",dInst,"in",tracked)) return;
      deliverInst(w,dInst);
      return;
    }
    if (index.igws.has(r.target)) {
      w.path="Internet gateway (one-to-one NAT)";
      if (!igwStep(w,index.igws.get(r.target),"out")) return;
      deliverNet(w,dst);
      return;
    }
    const nat=index.natGateways.get(r.target);
    if (nat) {
      w.path="NAT gateway → internet gateway";
      const nsn=index.subnets.get(nat.subnet);
      if (!naclStep(w,"nacl-in",nsn,"in",nat.eni)) return;
      const g=Lib.natgw(cfg,index,nat.id,cur(w),{idle:f.idle});
      const nFacts=[["NAT gateway",nat.name+" ("+nat.awsId+") in "+nsn.id+" · "+nat.ip+" · Elastic IP "+nat.eip],["Security group","none: a NAT gateway has no security group; only its subnet's network ACL filters it"]];
      const eq=[EQ,"PAT (overload) on an edge router; here the private-to-public step happens one hop later, on the internet gateway."];
      if (g.action==="rst") {
        w.add(nat.id,"natgw","SNAT",nat.name+": idle connection timed out → RST",g.why+" "+s.name+" thinks the connection is still open; the server never sees this packet. Fix: TCP keepalive below 350 seconds on the instance, or traffic more often.",
          [...nFacts,["RST","from "+nat.ip+" to "+s.ip+" (not a FIN)"],["Flow log",Lib.flowLog(cfg,nat.eni,cur(w),"ACCEPT")+" · the network ACL accepted the packet, so it is no REJECT; IdleTimeoutCount rose when the connection went idle; the RST shows in flow logs as "+nat.name+" "+nat.ip+" → "+s.name+" "+s.ip+" (TCP flags 4 if logged), on both network interfaces"],
            ["Source","https://docs.aws.amazon.com/vpc/latest/userguide/metrics-dimensions-nat-gateway.html · https://repost.aws/knowledge-center/vpc-troubleshoot-nat-gateway-connection"],eq],
          ck("aws cloudwatch get-metric-statistics --namespace AWS/NATGateway --metric-name IdleTimeoutCount --dimensions Name=NatGatewayId,Value="+nat.awsId+" --statistics Sum --period 300 --start-time <start> --end-time <end>","the Sum is above 0 for the period: connections timed out idle"),
          {drop:true,badge:{text:"✗ idle > 350 s · RST",tone:"deny"}},{read:{l4:["flags"]}});
        w.outcome="deny";
        return;
      }
      const tr="source "+cur(w).src+":"+cur(w).sport+" → "+g.src+":"+g.port+" (≈ port from 1024-65535)";
      w.translation=tr;
      w.add(nat.id,"natgw","SNAT",nat.name+": source → "+g.src,g.why,[...nFacts,["Translation",tr],
        ["Two views","AWS's NAT gateway guide describes this as translation to the Elastic IP; the two-stage view (the private IP, then the internet gateway to the Elastic IP) is what flow logs record (https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-records-examples.html)"],eq],
        ck("aws ec2 describe-nat-gateways --nat-gateway-ids "+nat.awsId,"NatGatewayAddresses: PrivateIp "+nat.ip+", PublicIp "+nat.eip+", AllocationId "+nat.allocation+"; State available"),{badge:{text:"SNAT → "+g.src,tone:"rewrite"}},
        {stack:x.mark(x.set(x.set(w.stack,"ip","src",g.src),"l4","ports",g.port+" → "+cur(w).dport),"l4","ports"),read:{ip:["src"]}});
      const r2=routeStep(w,"vpc-route-2",nsn);
      if (!r2) return;
      if (!index.igws.has(r2.target)) { w.add(vpc.id,"stop","Route",nsn.id+": no route to the IGW","The NAT gateway's subnet does not route "+f.dstIp+" to an internet gateway.",[[EQ,"An edge router without a default route."]],ck("aws ec2 describe-route-tables --filters Name=association.subnet-id,Values="+nsn.awsId,"0.0.0.0/0 is missing or points elsewhere")); w.outcome="unreachable"; return; }
      if (!naclStep(w,"nacl-out-2",nsn,"out",nat.eni)) return;
      if (!igwStep(w,index.igws.get(r2.target),"out")) return;
      deliverNet(w,dst);
      return;
    }
    const nva=index.instances.get(r.target);
    if (nva) {
      w.path="Appliance ("+nva.name+")";
      w.nva=nva;
      const off=f.srcDestOff||!nva.srcDestCheck, nsn=index.subnets.get(nva.subnet);
      if (!off) {
        w.add(vpc.id,"srcdst","Src/dst check",nva.name+": source/destination check drops it","The route sends "+f.dstIp+" to "+nva.name+"'s network interface "+nva.eni+". The packet is neither from nor to "+nva.name+" ("+nva.ip+"), and its source/destination check is on (the default): an instance must be the source or the destination of everything it sends or receives, so the packet is dropped (R22). "+
          "An appliance that forwards traffic (NAT, firewall, router) needs the check off. Where AWS discards it, before or after the appliance's security group and subnet ACL, is not documented (≈).",
          [["ENI",nva.eni+" · "+nva.ip],["Source/destination check","on"],["Packet",cur(w).src+" → "+cur(w).dst+": "+nva.name+" is neither"],
            ["Flow log","≈ the drop may not appear in flow logs at all: AWS does not document a record for a source/destination-check drop. Look for the missing ACCEPT on "+nva.eni+" and check SourceDestCheck."],
            [EQ,"A host port with IP source guard and a 'not for me' filter: fine for a server, wrong for a router; an appliance must be allowed to forward."]],
          ck("aws ec2 describe-network-interfaces --network-interface-ids "+nva.eni+" --query \"NetworkInterfaces[0].SourceDestCheck\"","SourceDestCheck true; turn it off with aws ec2 modify-network-interface-attribute --network-interface-id "+nva.eni+" --no-source-dest-check"),
          {drop:true,badge:{text:"✗ src/dst check",tone:"deny"}},{read:{ip:["src","dst"]}});
        w.outcome="deny";
        return;
      }
      if (!naclStep(w,"nacl-in",nsn,"in",nva.eni)) return;
      if (!sgStep(w,"sg-in",nva,"in",tracked)) return;
      w.add(vpc.id,"deliver","Deliver","Deliver to "+nva.name+" (for "+f.dstIp+")","With the source/destination check off, "+nva.name+"'s network interface "+nva.eni+" accepts a packet addressed to "+f.dstIp+": the appliance receives it and forwards it by its own rules (not walked here).",
        [["ENI",nva.eni+" · "+nva.mac+" · "+nva.ip],["Source/destination check","off"],[EQ,"A next-hop router on a transit VLAN: the frame is addressed to its MAC, the packet to someone else."]],
        ck("aws ec2 describe-network-interfaces --network-interface-ids "+nva.eni+" --query \"NetworkInterfaces[0].SourceDestCheck\"","SourceDestCheck false"),{},
        {stack:[x.eth("VPC router MAC",nva.mac,["src"]),...x.inner(w.stack)],read:{eth:["dst"]}});
      return;
    }
    w.add(vpc.id,"stop","Route",vpc.name+": route to "+r.target,"The route leads to "+r.target+", which the Hybrid or Multi-VPC flavor walks.",[[EQ,"A route toward the WAN edge."]],ck("aws ec2 describe-route-tables --filters Name=association.subnet-id,Values="+sn.awsId,"the route to "+r.target));
    w.outcome="unsupported";
  }

  function trace(cfg,index,flow) {
    const src=endpoint(cfg,index,flow.source,flow), dst=endpoint(cfg,index,flow.destination,flow);
    const protocol=(flow.protocol??"TCP").toUpperCase(), reply=Boolean(flow.reply);
    const fromNet=src.side==="internet"||src.side==="outside";
    const dstIp=fromNet?(dst.inst?.publicIp??dst.pub??dst.ip):dst.ip;
    const f={...flow,protocol,reply,srcPort:flow.srcPort??51000,dstPort:flow.dstPort??443,size:flow.size??1400,df:flow.df??true,
      srcIp:src.ip,dstIp,srcName:src.name,dstName:dst.side==="outside"&&dst.ip?dst.ip:dst.name};
    // A reply rides on the request's connection (walked first); an idle connection existed before it timed out.
    const req=reply?trace(cfg,index,{...flow,source:flow.destination,destination:flow.source,srcPort:f.dstPort,dstPort:f.srcPort,reply:false,idle:false}):null;
    const tracked=reply?req.outcome==="deliver":false;
    const vpcOf=(e)=>e.inst?index.vpcs.get(index.subnets.get(e.inst.subnet).vpc):e.nat?index.vpcs.get(index.subnets.get(e.nat.subnet).vpc):null;
    const vpc=vpcOf(src)??vpcOf(dst)??index.vpcs.get(cfg.vpcs[0].id), igw=[...index.igws.values()].find((g)=>g.vpc===vpc.id);
    let arrival;
    if (fromNet) arrival=[x.ip(f),x.l4(f,1460)];
    else if (src.inst) arrival=[x.eth(src.inst.mac,"VPC router MAC",["dst"]),x.ip(f),x.l4(f,src.inst.mtu-40)];
    else throw new Error("The Inside-the-VPC walk starts at an instance or on the Internet.");
    if (f.idle&&protocol==="TCP") arrival=x.set(arrival,"l4","flags","ACK");
    const w=walk(cfg,index,f,arrival);
    if (fromNet) fromInternet(w,src,dst,vpc,igw);
    else fromInstance(w,src,dst,vpc,igw,tracked);
    const {steps,outcome}=w.done();
    const order=[];
    for (const s of steps) { const k=s.at==="inet"?"inet":"aws"; if (order.at(-1)!==k) order.push(k); s.leg=order.length; }
    // Scene: the Internet left, the internet gateway, the NAT gateway raised behind, the VPC right; the hosts in front.
    const used=new Set(steps.map((s)=>s.at));
    const nodes={}, put=(id,spec,xyz,standby)=>{ nodes[id]={...spec,xyz,...(used.has(id)?(standby?{pipeline:true,standby}:{}):{compact:true})}; };
    nodes.inet={type:"Internet",label:"Internet",xyz:[-10,3.4,-2.6],...(used.has("inet")?{}:{compact:true})};
    if (igw) put(igw.id,{type:"Internet gateway",label:igw.name,tag:"1:1 NAT",size:"slim"},[-4.5,.6,.1],["NAT"]);
    const nats=(cfg.natGateways??[]).filter((n)=>index.subnets.get(n.subnet).vpc===vpc.id);
    nats.forEach((n,i)=>put(n.id,{type:"NAT gateway",label:n.name+" · "+n.eip,tag:index.subnets.get(n.subnet).name,size:"slim"},[.5+i*2.6,.6,-3.6],["SNAT"]));
    put(vpc.id,{type:"VPC",label:vpc.name,tag:vpc.cidr,accent:"steel"},[6,.6,.1],["Route","NACL","SG"]);
    // An outside address behind an appliance is drawn at the appliance (in the VPC); any other outside address on the Internet.
    const side=(e)=>e.inst?{at:vpc.id,label:e.name,port:e.inst.eni+" · "+e.inst.ip+" · "+e.inst.sgs.map((g)=>index.sgs.get(g).name).join(", ")}:
      e.nat?{at:e.nat.id,label:e.name,port:e.nat.ip+" · Elastic IP "+e.nat.eip}:
      w.nva?{at:vpc.id,label:w.nva.name+" (for "+e.ip+")",port:w.nva.eni+" · "+w.nva.ip}:{at:"inet",label:e.name,port:e.ip,cloud:true};
    const web=side(src), app=side(dst);
    const pos=(e,shift)=>e.cloud?[nodes.inet.xyz[0]-3.6,0,nodes.inet.xyz[2]+shift*1.5]:[nodes[e.at].xyz[0]+shift,0,nodes[e.at].xyz[2]+3.5];
    const both=web.at===app.at;
    nodes.web={type:"Endpoint",label:web.label,port:web.port,xyz:pos(web,both?-1.6:0),...(web.cloud?{shape:"cloud"}:{})};
    nodes.app={type:"Endpoint",label:app.label,port:app.port,xyz:pos(app,both?1.6:0),...(app.cloud?{shape:"cloud"}:{})};
    const links=[["web",web.at],["app",app.at]];
    if (igw) links.push(["inet",igw.id],[igw.id,vpc.id]);
    for (const n of nats) links.push([n.id,vpc.id]);
    return {nodes,links,steps,outcome,spine:igw?.id??vpc.id,packet:arrival,legs:order.map((k)=>({...LEGS[k]})),flavor:"vpc",
      source:{id:src.id,name:src.name,ip:src.ip},destination:{id:dst.id,name:dst.name,ip:dst.ip},protocol,srcPort:f.srcPort,dstPort:f.dstPort,host:nodes.app.label,reply,
      path:w.path,translation:w.translation};
  }

  Flavors.add({id:"vpc",label:"Inside the VPC",title:"AWS VPC packet walk",trace,
    tagline:"Walk a packet inside a VPC and to the Internet: internet gateway and NAT gateway translations, route tables, network ACLs in rule order, security groups that reference security groups, and the source/destination check, with the AWS CLI command for every step and the on-prem equivalent.",
    ui:{
      viewLabel:"AWS VPC",
      endpoints:(cfg,index)=>[...cfg.instances.map((i)=>{const s=index.subnets.get(i.subnet);return [i.id,i.name+" · "+i.ip+(i.publicIp?" ("+i.publicIp+")":"")+" · "+s.name+" · "+s.az.slice(-2)];}),
        ...(cfg.natGateways??[]).map((n)=>[n.id,n.name+" · "+n.eip+" · NAT gateway"]),...(cfg.internet?.hosts??[]).map((h)=>[h.id,h.name+" · "+h.ip+" · Internet"]),["ext","Outside address…"]],
      summary:(cfg)=>{const v=cfg.vpcs[0];return {title:v.name+" · "+v.cidr+" · "+cfg.region,cards:[
        ...(cfg.igws??[]).map((g)=>({title:g.name,info:"internet gateway of "+g.vpc+": one-to-one NAT for "+cfg.instances.filter((i)=>i.publicIp).map((i)=>i.name+" "+i.publicIp).join(", ")})),
        ...(cfg.natGateways??[]).map((n)=>({title:n.name+" · "+n.eip,info:"public NAT gateway in "+n.subnet+", private address "+n.ip})),
        ...cfg.subnets.filter((s)=>s.vpc===v.id).map((s)=>({title:s.name+" · "+s.cidr,info:s.az+" · "+s.routeTable+" · "+s.nacl+" · "+cfg.instances.filter((i)=>i.subnet===s.id).map((i)=>i.name).join(", ")}))]};},
      focusTargets:(cfg)=>[["inet","Internet"],...(cfg.igws??[]).map(({id,name})=>[id,name]),...(cfg.natGateways??[]).map(({id,name})=>[id,name]),...cfg.vpcs.slice(0,1).map(({id,name})=>[id,name])],
      failable:null,
      options:[
        {key:"reply",label:"Reply in an existing connection",default:false,title:"Walk the reply: the request is walked first, and its tracked connection decides the return"},
        {key:"idle",label:"Connection idle for more than 350 s",default:false,title:"The NAT gateway timed the connection out: the next packet gets a TCP RST (R21)"},
        {key:"srcDestOff",label:"Source/destination check off on the appliance",default:false,title:"Turn the check off on the appliance the route points to (R22)"}],
      traffic:[["unicast","TCP or UDP (first segment)"]],
      noPorts:[],
      checkFlow:(flow)=>flow.destination==="ext"&&!flow.externalIp?"Enter the outside address.":"",
      flowFacts:(run)=>[["Source",run.source.name+" · "+run.source.ip],["Destination",run.destination.name+" · "+(run.destination.ip??"")],["Path",run.path??"—"],...(run.translation?[["Translation",run.translation]]:[])],
      links:[["Internet gateways","https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html"],["NAT gateways","https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html"],
        ["Troubleshoot NAT gateways (350 s idle, RST)","https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateway-troubleshooting.html"],["Network ACL rules","https://docs.aws.amazon.com/vpc/latest/userguide/nacl-rules.html"],
        ["Security group rules and referencing","https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"],["Security group connection tracking","https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html"],
        ["Source/destination checks (NAT instances)","https://docs.aws.amazon.com/vpc/latest/userguide/work-with-nat-instances.html"],["Subnet sizing and reserved addresses","https://docs.aws.amazon.com/vpc/latest/userguide/subnet-sizing.html"],
        ["Flow log records","https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html"],["How Reachability Analyzer works","https://docs.aws.amazon.com/vpc/latest/reachability/how-reachability-analyzer-works.html"]],
      mapperIntro:"Replace the sample values with your own: instance addresses and public addresses, the NAT gateway's Elastic IP, names, and the AWS resource IDs the commands print. IDs stay the same, so the traces keep working. Routes, NACL and security group rules are in the JSON editor.",
    },
    notes:["The Inside-the-VPC flavor walks one packet inside VPC-App and between it and the Internet; it models documented AWS behaviour offline and never calls AWS. "+
      "The internet gateway translates one-to-one between an instance's private address and its public or Elastic IP (R20); it filters nothing, and an instance without a public address cannot use it even when its subnet routes 0.0.0.0/0 to it. "+
      "A public NAT gateway translates the source to its own private address (a port from 1024-65535), and the internet gateway then maps that address to the NAT gateway's Elastic IP; it accepts no unsolicited inbound connection, has no security group, and after 350 seconds idle it answers with a TCP RST (the IdleTimeoutCount metric) (R21). "+
      "Network ACLs are stateless and evaluated from the lowest rule number, the first match applies (R13); they do not filter traffic between two instances of the same subnet (R14). Security groups are stateful (R16), and a rule may name another security group: every network interface that carries it matches by its private address. "+
      "An instance must be the source or the destination of what it sends or receives unless its source/destination check is off (R22): an appliance behind a route needs it off. Instances cannot use the five reserved addresses of a subnet (network, .1 VPC router, .2 DNS, .3 future use, the last address, R19).",
      "Every step has an On-prem equivalent line and the AWS CLI command that shows the same decision on a live account; the first AWS step carries Reachability Analyzer (create-network-insights-path, start-network-insights-analysis), and every drop the VPC Flow Logs record that would show it. "+
      "The flow log records the private address on the instance's network interface, after the internet gateway translated it. Three drops are not REJECT records: an unsolicited connection to the NAT gateway is logged ACCEPT on its interface (the network ACL let it in) and dropped by the NAT gateway, after an idle timeout the packet passes the network ACL (IdleTimeoutCount rose when the connection went idle, and the RST from the NAT gateway to the instance is an ordinary packet in the flow logs), and a packet from an instance without a public address is logged ACCEPT as it leaves the instance (≈).",
      "Values marked ≈ are not documented exactly: the NAT gateway's source port (the range is), the VPC answering ARP for a neighbour in the same subnet (described in AWS talks), where a packet from an instance without a public address is discarded (the twin drops it at the internet gateway), "+
      "where a source/destination-check drop happens relative to the appliance's security group and ACL, and flow log counts and timestamps. Not modelled: IPv6 and egress-only internet gateways, private NAT gateways, gateway route tables (ingress routing), ICMP and MTU in this flavor, the AWS-internal encapsulation."],
  });
  return {trace,endpoint};
})();

if (typeof module!=="undefined") module.exports=AwsVpc;
