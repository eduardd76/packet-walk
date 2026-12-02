"use strict";
// AWS technology pack ("Hybrid VPC"): registers the AWS hybrid model with the Packet Walk core. Vendor AWS, one technology,
// flavors over one lab (tech/aws/flavors.js); Hybrid (DX · VPN · TGW) ships first.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof AwsConfig!=="undefined" ? AwsConfig : require("./config.js");
  const Lab = typeof AwsLab!=="undefined" ? AwsLab : require("./model.js");
  const Packs = typeof AwsPacks!=="undefined" ? AwsPacks : require("./packs.js");
  const Flavors = typeof AwsFlavors!=="undefined" ? AwsFlavors : require("./flavors.js");

  const doc=(t,u)=>[t,"https://docs.aws.amazon.com/"+u];
  const base={
    id:"aws",
    vendor:"AWS",
    name:"Hybrid VPC",
    title:"AWS hybrid packet walk",
    sample:Config.demo,
    validate:Config.validate,
    ui:{
      viewLabel:"AWS HYBRID",
      tagline:"Walk a packet from your data centre into a VPC and back: Direct Connect, Site-to-Site VPN, Transit Gateway, route tables, NACLs and security groups, with the AWS CLI command for every step and the on-prem equivalent.",
      summary:(cfg)=>{
        const O=cfg.onprem, dev=(r)=>O.devices.find((d)=>d.role===r).name;
        return {title:O.name+" · AS "+O.asn+" ↔ "+cfg.region,cards:[
          {title:O.name+" · AS "+O.asn,info:dev("core")+", "+dev("firewall")+" (zone-based firewall, customer gateway), "+dev("ce")+"; "+O.hosts.map((h)=>h.name+" "+h.ip).join(", ")},
          ...cfg.dx.connections.map((c)=>({title:c.name+" · "+cfg.dx.vifs.filter((v)=>v.connection===c.id).map((v)=>"VIF "+v.vlan).join("/"),
            info:cfg.dx.vifs.filter((v)=>v.connection===c.id).map((v)=>v.type+" VIF "+v.vlan+" MTU "+v.mtu+" → "+cfg.dx.gateways.find((g)=>g.id===v.dxgw).name).join("; ")})),
          {title:"Site-to-Site VPN · "+cfg.vpn.connections.length+" × 2 tunnels",info:cfg.vpn.connections.map((c)=>c.name+" ("+c.routing+") → "+(c.attach.tgw??c.attach.vgw)).join("; ")},
          ...cfg.tgws.map((t)=>({title:t.name+" · "+t.routeTables.length+" route tables",info:t.attachments.map((a)=>a.id+" → "+a.routeTable).join("; ")})),
          {title:cfg.vpcs.map((v)=>v.name).join(" · "),info:cfg.vpcs.map((v)=>v.name+" "+v.cidr).join("; ")}]};
      },
      focusTargets:(cfg)=>[...cfg.onprem.devices.map(({id,name})=>[id,name]),...cfg.dx.connections.map((c,i)=>[i?c.id:"dx",c.name]),
        ...cfg.tgws.map(({id,name})=>[id,name]),...cfg.vgws.map(({id,name})=>[id,name]),...cfg.vpcs.map(({id,name})=>[id,name])],
      endpoints:(cfg,index)=>[...cfg.onprem.hosts.map((h)=>[h.id,h.name+" · "+h.ip+" · "+cfg.onprem.name]),
        ...cfg.instances.map((i)=>{const s=index.subnets.get(i.subnet);return [i.id,i.name+" · "+i.ip+" · "+index.vpcs.get(s.vpc).name+" · "+s.az.slice(-2)];}),
        ...cfg.dns.records.map((r)=>[r.id,r.name+" · DNS name"]),["ext","Outside address…"]],
      failable:{label:"Unavailable link",choices:(cfg)=>[
        ...cfg.dx.connections.map((c)=>["dx:"+c.id,c.name+" (every VIF on it)"]),
        ...cfg.vpn.connections.flatMap((c)=>[1,2].map((n)=>["tunnel:"+c.id+"/"+n,c.name+" tunnel "+n])),
        ...cfg.dx.connections.slice(0,1).flatMap((d)=>cfg.vpn.connections.filter((c)=>c.attach.tgw).map((c)=>["dx:"+d.id+"+tunnel:"+c.id+"/1",d.name+" and "+c.name+" tunnel 1"]))]},
      options:[
        {key:"reply",label:"Reply in an existing connection",default:false,title:"Walk the reply: the request is walked first in the other direction, and its firewall session and tracked connection decide the return"},
        {key:"staticOverride",label:"Mistake: static route to the VPN",default:false,title:"rt-vpc keeps a static 10.10.0.0/16 → the VPN attachment, left from a migration: static beats propagated (R3)"},
        {key:"specificOverVpn",label:"Mistake: /24 over the VPN only",default:false,title:"On-prem advertises 10.10.20.0/24 over the VPN only: the longest prefix wins before any preference"},
        {key:"noPropagation",label:"Mistake: no propagation into rt-vpc",default:false,title:"The DXGW and VPN attachments do not propagate into rt-vpc (R4)"},
        {key:"blackhole",label:"Mistake: blackhole route",default:false,title:"rt-vpc holds a static 10.10.20.0/24 blackhole route (R4)"},
        {key:"strictNacl",label:"Mistake: strict outbound NACL",default:false,title:"acl-app outbound allows only TCP 443 to on-prem: replies to ephemeral ports are denied (R13)"},
        {key:"dnsPublic",label:"Mistake: DNS forwards everything out",default:false,title:"The on-prem DNS forwards every query to the Internet: names get their public answer"},
        {key:"resolverForward",label:"DNS: forward to the Resolver",default:false,title:"The on-prem DNS forwards corp.example to the Route 53 Resolver inbound endpoint (R29)"}],
      traffic:[["unicast","TCP or UDP (first segment)"],["ping","Ping, DF clear"],["ping-df","Ping with DF set"]],
      noPorts:["ping","ping-df"],
      checkFlow:(flow)=>flow.source==="ext"||/-dns$/.test(flow.source)?"Start at an on-prem host or an instance.":"",
      flowFacts:(run)=>[["Source",run.source.name+" · "+run.source.ip],["Destination",run.destination.name+" · "+run.destination.ip],["Path",run.path??"on-prem only"],
        ...(run.reply?[["Return path",run.returnPath??"—"]]:[]),...(run.dns?[["DNS",run.dns.text]]:[])],
      choices:(of,cfg)=>(String(of).split("/").reduce((o,k)=>o?.[k],cfg)??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample values with your own: instance and on-prem host addresses, names, and the AWS resource IDs the commands print. IDs stay the same, so the traces keep working. Routes, NACL and security group rules are in the JSON editor.",
      editorIntro:"Import a Packet Walk AWS JSON file or edit it below: onprem (hosts, the core, firewall and CE devices, BGP local preferences, static routes, firewall zones and policies, what on-prem advertises over each VIF or VPN), "+
        "dx (connections, VIFs with VLAN, MTU and addresses, Direct Connect gateways with their associations and allowed prefixes), vpn (customer gateways, connections with two tunnels each), tgws (route tables with static routes, attachments with association and propagations), "+
        "vgws, vpcs, subnets, routeTables, nacls, securityGroups, instances, dns and mistakes. AWS resource IDs are shown as they are. Valid configurations are saved in this browser.",
      notes:["The AWS pack models documented AWS behaviour offline; it never calls AWS. The Hybrid flavor walks one packet between a data centre and a VPC: over a Direct Connect transit VIF through a Direct Connect gateway to a transit gateway, over a Site-to-Site VPN attached to the transit gateway, "+
        "or, for VPC-Legacy, over a private VIF or a static VPN to a virtual private gateway. Route choice follows AWS's rules, not BGP best path: in a VPC route table the longest prefix wins, then static beats prefix list beats propagated, and among propagated routes Direct Connect BGP, then VPN static, then VPN BGP; "+
        "a propagated route never overrides the local route. In a TGW route table the longest prefix wins, then for one CIDR the attachment type decides (static, system, prefix list, VPC, Direct Connect gateway, Connect, VPN over Direct Connect, VPN), and only within one type BGP (shorter AS path, then lower MED): prepending cannot move traffic from Direct Connect to the VPN; every attachment is associated with exactly one route table and may propagate into several; a blackhole route drops. "+
        "The Direct Connect gateway is a control-plane-only eBGP route server with its own ASN: toward on-prem it advertises the association's allowed prefixes, it passes no prefixes from one VIF to another without SiteLink, and it is never on the data path, so it is drawn above, never as a step. Network ACLs are stateless (first match by rule number, an explicit * deny), security groups are stateful (a tracked response needs no rule). "+
        "MTU: EC2 9001, the transit gateway 8500 (1500 over VPN), private VIF 9001, transit VIF 8500, Site-to-Site VPN at most 1446 (MSS 1406) with no jumbo frames, and FW-1's tunnels use AWS's sample pairing ip mtu 1400 with adjust-mss 1379; the transit gateway returns ICMP Fragmentation Needed only for traffic entering on a VPC attachment.",
        "Every AWS step has an On-prem equivalent line (the VPC router as a distributed default gateway, a security group as a stateful ACL on the vNIC, a NACL as a stateless ACL on the SVI, a TGW route table as a VRF, the DXGW as a BGP route server) and the AWS CLI command that shows the same decision on a live account; "+
        "the first step in the VPC, the TGW or the VGW carries Reachability Analyzer (create-network-insights-path, start-network-insights-analysis), which sees only the AWS side. Every drop on an AWS node shows a VPC Flow Logs record (default format, REJECT) or a TGW flow log loss counter. "+
        "The on-prem side (a core router, a zone-based firewall that is also the customer gateway, a CE router) is a generic modelled edge that uses IOS XE-style syntax; a firewall session is bound to the zone pair that created it, so a reply that returns over the other path is dropped. "+
        "The edge sits behind a seam (tech/aws/onprem.js and tech/aws/cloud.js exchange only a packet, a path and a session), so a later pack can replace it with a real campus or firewall walk.",
        "Values marked ≈ are not documented exactly: the MSS a TGW clamps to (the twin uses the egress MTU minus 40, 1406 on a VPN), the MSS in the generated customer gateway configuration (1379), which tunnel carries traffic when both are up (VPN ECMP spreads flows; the twin draws tunnel 1), which TGW ENI receives traffic from Direct Connect or a VPN, MSS clamping on a VGW, "+
        "whether one Direct Connect gateway may hold a VGW and a TGW association at once (the sample uses two), what a TGW does with an oversized packet on a Direct Connect attachment, the AS path toward on-prem beyond the DXGW's ASN, the firewall's command output and drop counters, flow log counts and timestamps, IPsec SPIs and sequence numbers. "+
        "A TCP walk is the first segment of its direction (the SYN, or the SYN-ACK of a reply, 60 bytes ≈). Not modelled: IPv6, Cloud WAN, inter-Region peering, public VIFs, SiteLink, MACsec, BGP communities, Accelerated or Private IP VPN, ECMP across VPN connections, TTL, the encapsulation AWS uses inside its network, "+
        "Gateway Load Balancer and Network Firewall, TGW Connect, multicast, multi-account sharing."],
      links:[doc("Route priority in VPC route tables","vpc/latest/userguide/route-tables-priority.html"),doc("How transit gateways work","vpc/latest/tgw/how-transit-gateways-work.html"),
        doc("Transit gateway quotas and MTU","vpc/latest/tgw/transit-gateway-quotas.html"),doc("Direct Connect gateways","directconnect/latest/UserGuide/direct-connect-gateways-intro.html"),
        doc("Direct Connect allowed prefixes","directconnect/latest/UserGuide/allowed-to-prefixes.html"),doc("Direct Connect virtual interfaces and MTU","directconnect/latest/UserGuide/WorkingWithVirtualInterfaces.html"),
        doc("Site-to-Site VPN quotas (MTU, MSS)","vpn/latest/s2svpn/vpn-limits.html"),doc("Site-to-Site VPN route priority","vpn/latest/s2svpn/vpn-route-priority.html"),
        doc("Network ACL rules","vpc/latest/userguide/nacl-rules.html"),doc("Network ACLs with a transit gateway","vpc/latest/tgw/tgw-nacls.html"),
        doc("Security group connection tracking","AWSEC2/latest/UserGuide/security-group-connection-tracking.html"),doc("Flow log records","vpc/latest/userguide/flow-log-records.html"),
        doc("Subnet sizing and reserved addresses","vpc/latest/userguide/subnet-sizing.html"),doc("How Reachability Analyzer works","vpc/latest/reachability/how-reachability-analyzer-works.html")],
    },
  };
  // Flavors: one lab, one storage key; each flavor its own walk, use cases, title and texts.
  const flavors=Flavors.list().map((f)=>[f.id,f.label]);
  const variant=(id)=>{
    const f=Flavors.get(id)??Flavors.list()[0];
    return {...base,flavor:f.id,flavorLabel:f.label,title:f.title??base.title,flavors,forFlavor:variant,
      ui:{...base.ui,...(f.tagline?{tagline:f.tagline}:{}),...(f.notes?{notes:f.notes}:{}),...(f.ui??{})},
      trace:(cfg,index,flow)=>Lab.trace(cfg,index,{...flow,flavor:f.id}),useCases:Packs.forFlavor(f.id)};
  };
  Core.registerTech(variant(flavors[0][0]));
})();
