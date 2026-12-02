"use strict";
// AWS use cases per flavor: presets, verify commands and the mapping-form schema. Presets name endpoints by sample ID and take
// their ports from a security group (permit:"sg-app" → its first inbound port; replyTo:"sg-app" → the reply from that port),
// so a learner's mapped lab keeps permitted presets permitted.
const AwsPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Lab = typeof AwsLab!=="undefined" ? AwsLab : require("./model.js");

  const text=(key,label)=>({key,label,type:"text"});
  const schema = {
    instances:[text("name","Name"),text("ip","Private IPv4 address"),text("awsId","Instance ID"),text("eni","ENI ID"),text("publicIp","Public IPv4 address (if any)")],
    igws:[text("name","Name"),text("awsId","Internet gateway ID")],
    natGateways:[text("name","Name"),text("ip","Private IPv4 address"),text("eip","Elastic IP"),text("awsId","NAT gateway ID"),text("allocation","Allocation ID"),text("eni","ENI ID")],
    "internet/hosts":[text("name","Name"),text("ip","IPv4 address")],
    subnets:[text("name","Name"),text("awsId","Subnet ID")],
    vpcs:[text("name","Name"),text("awsId","VPC ID")],
    securityGroups:[text("name","Group name"),text("awsId","Security group ID")],
    nacls:[text("awsId","Network ACL ID")],
    routeTables:[text("awsId","Route table ID")],
    "onprem/hosts":[text("name","Name"),text("ip","IPv4 address")],
    "dx/vifs":[text("awsId","Virtual interface ID")],
    "vpn/connections":[text("name","Name"),text("awsId","VPN connection ID")],
    tgws:[text("name","Name"),text("awsId","Transit gateway ID")],
  };
  const typeLabels = {instances:"Instance",subnets:"Subnet",vpcs:"VPC",securityGroups:"Security group",nacls:"Network ACL",routeTables:"Route table",
    "onprem/hosts":"On-prem host","dx/vifs":"Direct Connect VIF","vpn/connections":"VPN connection",tgws:"Transit gateway",
    igws:"Internet gateway",natGateways:"NAT gateway","internet/hosts":"Internet host"};

  const toApp={source:"srv1",destination:"app1",permit:"sg-app"}, back={source:"app1",destination:"srv1",replyTo:"sg-app",reply:true}, dxDown={unavailableSpine:"dx:dxcon1"};
  const hybrid = [
    {id:"dx",group:"Direct Connect",title:"On-prem to a VPC over Direct Connect and a transit gateway",
      summary:"App-Srv-1 reaches App-1: Core-1 prefers the BGP route from CE-1, FW-1 inspects INSIDE→AWS-DX, CE-1 sends it on VLAN 801 of the transit VIF. TGW-1 looks it up in rt-onprem (the DXGW attachment's route table), the VPC routes it locally, the NACL and the security group allow 443. The reply takes the same path back: the TGW prefers the DXGW route over the VPN route for the same prefix.",
      presets:[{id:"dx",label:"App-Srv-1 → App-1 · TCP {port}",flow:{...toApp}},{id:"dx-reply",label:"App-1 → App-Srv-1 (reply)",flow:{...back}}],
      verify:["show ip route {instances.app1.ip}  (Core-1: B 10.20.0.0/16, local-pref 200 via CE-1)","show bgp ipv4 unicast {instances.app1.ip}  (CE-1: best path from the transit VIF's Amazon address)",
        "aws directconnect describe-virtual-interfaces --virtual-interface-id {dx/vifs.vif-transit.awsId}  (vlan, mtu 8500, bgpPeers up)",
        "aws ec2 describe-transit-gateway-route-tables --filters Name=transit-gateway-id,Values={tgws.tgw1.awsId}  (rt-onprem and rt-vpc), then search-transit-gateway-routes in each",
        "aws ec2 describe-network-acls --filters Name=association.subnet-id,Values={subnets.sn-app-a.awsId}","aws ec2 describe-security-group-rules --filters Name=group-id,Values={securityGroups.sg-app.awsId}"]},
    {id:"failover",group:"Failover",title:"New flows from AWS, and Direct Connect failover to the VPN",
      summary:"App-1 opens its own connection: FW-1's AWS-DX→INSIDE policy allows 443 to App-Srv-1. With DX-FRA-1 down, BGP over the VIFs is gone: Core-1 falls back to FW-1's VPN route, FW-1 encrypts on Tunnel1, TGW-1 receives it on the VPN attachment, and the reply leaves on the VPN too, so FW-1 finds the session on INSIDE-AWS-VPN.",
      presets:[{id:"aws-new",label:"App-1 → App-Srv-1 · TCP 443 (new)",flow:{source:"app1",destination:"srv1",dstPort:443}},
        {id:"dx-down",label:"App-Srv-1 → App-1, DX down",flow:{...toApp,...dxDown}},{id:"dx-down-reply",label:"App-1 → App-Srv-1 (reply), DX down",flow:{...back,...dxDown}}],
      verify:["aws ec2 describe-vpn-connections --vpn-connection-ids {vpn/connections.vpn-tgw.awsId} --query \"VpnConnections[0].VgwTelemetry\"  (Status UP, AcceptedRouteCount per tunnel)",
        "show crypto ipsec sa peer 192.0.2.10  (FW-1: encaps and decaps grow)","show policy-map type inspect zone-pair INSIDE-AWS-VPN sessions  (FW-1)","show ip route {instances.app1.ip}  (Core-1: only the local-pref 100 route via FW-1 is left)"]},
    {id:"asymmetric",group:"Asymmetric return",title:"Works one way only: the reply comes back over the VPN",
      summary:"The request goes over Direct Connect; the reply takes the VPN because a static route left from a migration beats the DXGW-propagated one, or because on-prem advertises a more specific /24 over the VPN only. FW-1's session is bound to INSIDE-AWS-DX, so the SYN-ACK arriving in zone AWS-VPN has no session and is dropped.",
      presets:[{id:"static-wins",label:"App-1 → App-Srv-1 (reply), static route to the VPN",flow:{...back,staticOverride:true}},
        {id:"lpm-wins",label:"App-1 → App-Srv-1 (reply), /24 over the VPN",flow:{...back,specificOverVpn:true}}],
      verify:["aws ec2 search-transit-gateway-routes --transit-gateway-route-table-id <rt-vpc ID> --filters \"Name=route-search.longest-prefix-match,Values={onprem/hosts.srv1.ip}/32\"  (the route and its Type: static or propagated)",
        "show policy-map type inspect zone-pair INSIDE-AWS-DX sessions  (FW-1: the session of the request)","show platform hardware qfp active feature firewall drop all  (FW-1: the drop counter grows)"]},
    {id:"tgw-faults",group:"TGW route tables",title:"The route is there, but the TGW drops it",
      summary:"rtb-app sends on-prem traffic to TGW-1, but rt-vpc has no route: the DXGW and VPN attachments do not propagate into it (the association is not the propagation). Or a more specific static blackhole route drops it. The TGW flow log names the reason.",
      presets:[{id:"no-prop",label:"App-1 → App-Srv-1, no propagation",flow:{source:"app1",destination:"srv1",dstPort:443,noPropagation:true}},
        {id:"blackhole",label:"App-1 → App-Srv-1, blackhole route",flow:{source:"app1",destination:"srv1",dstPort:443,blackhole:true}}],
      verify:["aws ec2 get-transit-gateway-route-table-propagations --transit-gateway-route-table-id <rt-vpc ID>","aws ec2 get-transit-gateway-route-table-associations --transit-gateway-route-table-id <rt-vpc ID>",
        "aws ec2 search-transit-gateway-routes --transit-gateway-route-table-id <rt-vpc ID> --filters Name=state,Values=blackhole"]},
    {id:"mtu",group:"MTU and MSS",title:"Works for small packets only",
      summary:"App-1 may send 9001-byte packets, but TGW-1 carries 8500: entering on a VPC attachment, the TGW drops the 8600-byte ping and returns ICMP Fragmentation Needed. Over the VPN the limit is 1446 (no jumbo frames, no PMTUD from AWS): FW-1 drops a 1500-byte packet with DF and clamps the TCP MSS to 1379.",
      presets:[{id:"jumbo",label:"App-1 → App-Srv-1 · ping 8600 DF",flow:{source:"app1",destination:"srv1",traffic:"ping-df",size:8600}},
        {id:"vpn-mtu",label:"App-Srv-1 → App-1 · ping 1500 DF, DX down",flow:{source:"srv1",destination:"app1",traffic:"ping-df",size:1500,...dxDown}},
        {id:"vpn-mss",label:"App-Srv-1 → App-1 · TCP SYN, DX down",flow:{...toApp,...dxDown}}],
      verify:["ping -M do -s 8572 {onprem/hosts.srv1.ip}  (on App-1: 8600 bytes with DF; Frag needed and DF set, mtu = 8500)","show interfaces Tunnel1 | include MTU  (FW-1: ip mtu 1446)","show running-config interface Tunnel1 | include adjust-mss  (FW-1)"]},
    {id:"nacl",group:"NACLs",title:"Works from the VPC but not from on-prem: stateless NACLs",
      summary:"With a strict outbound NACL that allows only 443, the request reaches App-1 (inbound rule 100) but the reply, sent to the client's ephemeral port 51000, hits the * deny on the way out. The security group allowed it as a tracked response; the NACL is stateless and checks it again. The flow log shows REJECT.",
      presets:[{id:"nacl-ok",label:"App-Srv-1 → App-1, strict NACL",flow:{...toApp,strictNacl:true}},{id:"nacl-ephemeral",label:"App-1 → App-Srv-1 (reply), strict NACL",flow:{...back,strictNacl:true}}],
      verify:["aws ec2 describe-network-acls --network-acl-ids {nacls.acl-app.awsId}  (Entries, Egress true: is 1024-65535 allowed?)","aws ec2 describe-flow-logs  (then search the log group for REJECT records of {instances.app1.eni})"]},
    {id:"dns",group:"DNS",title:"The name resolves to the public address",
      summary:"app.corp.example has a private answer (10.20.1.10, private hosted zone) and a public one (203.0.113.30). The Amazon DNS server answers only inside the VPC: unless the on-prem DNS forwards corp.example to the Route 53 Resolver inbound endpoint, on-prem gets the public answer and the flow leaves through the Internet edge, never Direct Connect.",
      presets:[{id:"dns-public",label:"User-PC → app.corp.example, public answer",flow:{source:"user1",destination:"app-dns",permit:"sg-app",dnsPublic:true}},
        {id:"dns-resolver",label:"User-PC → app.corp.example, Resolver forwarding",flow:{source:"user1",destination:"app-dns",permit:"sg-app",resolverForward:true}}],
      verify:["nslookup app.corp.example 10.10.0.53  (on User-PC: which answer?)","aws route53resolver list-resolver-endpoints  (the inbound endpoint's IP addresses)","show ip nat translations  (FW-1: the public flow)"]},
    {id:"overlap",group:"Overlapping CIDRs",title:"The same addresses on both sides",
      summary:"An old lab subnet on-prem, 10.20.9.0/24, sits inside VPC-App's 10.20.0.0/16. From App-1, the VPC's local route wins over anything on-prem advertises. From App-Srv-1, Core-1's connected VLAN 209 wins: each side keeps the traffic to itself.",
      presets:[{id:"overlap",label:"App-1 → Lab-Host · TCP 22",flow:{source:"app1",destination:"lab1",dstPort:22}},
        {id:"overlap-onprem",label:"App-Srv-1 → 10.20.9.5 · TCP 22",flow:{source:"srv1",destination:"ext",externalFrom:"lab1",dstPort:22}}],
      verify:["aws ec2 describe-route-tables --route-table-ids {routeTables.rtb-app.awsId}  (the local route 10.20.0.0/16)","show ip route 10.20.9.5  (Core-1: C 10.20.9.0/24, Vlan209)"]},
    {id:"legacy",group:"Virtual private gateway",title:"The VGW design: VPC-Legacy",
      summary:"VPC-Legacy is reached through VGW-Legacy, over the private VIF 802 (MTU 9001) via DXGW-Legacy, or over VPN-Legacy with static routes. A VGW chooses by a fixed preference: Direct Connect BGP, then VPN static, then VPN BGP; with DX down it uses the VPN's static route.",
      presets:[{id:"legacy",label:"App-Srv-1 → Legacy-1 · TCP {port}",flow:{source:"srv1",destination:"legacy1",permit:"sg-legacy"}},
        {id:"legacy-pref",label:"Legacy-1 → App-Srv-1 · TCP 443",flow:{source:"legacy1",destination:"srv1",dstPort:443}},
        {id:"legacy-dx-down",label:"Legacy-1 → App-Srv-1, DX down",flow:{source:"legacy1",destination:"srv1",dstPort:443,...dxDown}}],
      verify:["aws ec2 describe-route-tables --route-table-ids {routeTables.rtb-legacy.awsId}  (propagated routes, Origin EnableVgwRoutePropagation)","aws directconnect describe-virtual-interfaces --virtual-interface-id {dx/vifs.vif-private.awsId}  (mtu 9001)",
        "aws ec2 describe-vpn-connections --vpn-connection-ids {vpn/connections.vpn-legacy.awsId}  (Routes: 10.10.0.0/16, static)"]},
  ];

  // Inside the VPC (flavor vpc): the Internet edge (IGW, NAT gateway), three tiers, NACL order, one subnet, an appliance.
  const net={dstPort:443};
  const vpc = [
    {id:"igw",group:"Internet gateway",title:"The internet gateway: one-to-one NAT, no filter",
      summary:"Client reaches Web-1 at its public address 203.0.113.20: the internet gateway translates the destination to 10.20.10.20 (one-to-one), the VPC's local route delivers it, acl-pub and sg-web allow 443. The reply leaves through the same internet gateway, which puts the public address back as the source. The internet gateway itself filters nothing.",
      presets:[{id:"igw-in",label:"Client → Web-1 · TCP {port}",flow:{source:"client1",destination:"web1",permit:"sg-web"}},
        {id:"igw-out",label:"Web-1 → Client (reply)",flow:{source:"web1",destination:"client1",replyTo:"sg-web",reply:true}}],
      verify:["aws ec2 describe-internet-gateways --internet-gateway-ids {igws.igw1.awsId}  (attached to the VPC)","aws ec2 describe-network-interfaces --network-interface-ids {instances.web1.eni}  (Association.PublicIp {instances.web1.publicIp})",
        "aws ec2 describe-route-tables --filters Name=association.subnet-id,Values={subnets.sn-pub-a.awsId}  (0.0.0.0/0 → the internet gateway)"]},
    {id:"nat",group:"NAT gateway",title:"Private instances to the Internet: the NAT gateway",
      summary:"App-1 has no public address: rtb-app sends 0.0.0.0/0 to NAT-A, which translates the source to its private address 10.20.10.50 and a port; the internet gateway then maps 10.20.10.50 to the Elastic IP 203.0.113.40. Nothing from the Internet can open a connection through it, and a connection idle for 350 seconds gets a TCP RST. App-3's subnet routes 0.0.0.0/0 straight to the internet gateway, but App-3 has no public address.",
      presets:[{id:"natgw",label:"App-1 → Client · TCP 443",flow:{source:"app1",destination:"client1",...net}},
        {id:"natgw-in",label:"Client → NAT-A's Elastic IP · TCP 443 (new)",flow:{source:"client1",destination:"nat-a",...net}},
        {id:"natgw-idle",label:"App-1 → Client, idle for more than 350 s",flow:{source:"app1",destination:"client1",...net,idle:true}},
        {id:"no-public-ip",label:"App-3 → Client · TCP 443, no public address",flow:{source:"app3",destination:"client1",...net}}],
      verify:["aws ec2 describe-nat-gateways --nat-gateway-ids {natGateways.nat-a.awsId}  (PrivateIp {natGateways.nat-a.ip}, PublicIp {natGateways.nat-a.eip})",
        "aws cloudwatch get-metric-statistics --namespace AWS/NATGateway --metric-name IdleTimeoutCount --dimensions Name=NatGatewayId,Value={natGateways.nat-a.awsId} --statistics Sum --period 300 --start-time <start> --end-time <end>",
        "aws ec2 describe-instances --instance-ids {instances.app3.awsId} --query \"Reservations[0].Instances[0].PublicIpAddress\"  (null: no public address)"]},
    {id:"tiers",group:"Security groups",title:"Three tiers: security groups that name security groups",
      summary:"sg-app allows 8080 from sg-web, sg-db allows 5432 from sg-app: a rule that names a security group matches every network interface that carries it, by its private address. Web-1 reaches App-1, App-1 reaches DB-1, and Web-1 cannot reach DB-1 although the database subnet's network ACL allows the whole VPC.",
      presets:[{id:"web-app",label:"Web-1 → App-1 · TCP {port}",flow:{source:"web1",destination:"app1",permit:"sg-app:sg-web"}},
        {id:"app-db",label:"App-1 → DB-1 · TCP {port}",flow:{source:"app1",destination:"db1",permit:"sg-db:sg-app"}},
        {id:"web-db",label:"Web-1 → DB-1 · TCP {port}",flow:{source:"web1",destination:"db1",permit:"sg-db"}}],
      verify:["aws ec2 describe-security-group-rules --filters Name=group-id,Values={securityGroups.sg-db.awsId}  (ReferencedGroupInfo: the source group)",
        "aws ec2 describe-network-acls --filters Name=association.subnet-id,Values={subnets.sn-db-a.awsId}"]},
    {id:"filters",group:"NACL order",title:"First match wins, and no NACL inside one subnet",
      summary:"acl-pub has rule 90 deny for a scanner and rule 100 allow HTTPS from anywhere: rules are read from the lowest number and the first match decides, so the scanner is dropped although a later rule allows 443. Between App-1 and App-2, in the same subnet, no network ACL is evaluated at all: only the two security groups.",
      presets:[{id:"nacl-deny-first",label:"Scanner → Web-1 · TCP {port}",flow:{source:"scan1",destination:"web1",permit:"sg-web"}},
        {id:"same-subnet",label:"App-1 → App-2 · TCP {port}",flow:{source:"app1",destination:"app2",permit:"sg-app:sg-app"}}],
      verify:["aws ec2 describe-network-acls --network-acl-ids {nacls.acl-pub.awsId}  (Entries in RuleNumber order)","aws ec2 describe-flow-logs  (then search the log group for REJECT records of {instances.web1.eni})"]},
    {id:"nva",group:"Appliance",title:"An appliance behind a route: the source/destination check",
      summary:"rtb-app sends 172.16.0.0/16 to NVA-1's network interface. The packet is neither from nor to NVA-1, and the source/destination check is on by default, so it is dropped. With the check off, NVA-1 receives it and can forward it.",
      presets:[{id:"nva",label:"App-1 → 172.16.5.5 · TCP 443",flow:{source:"app1",destination:"ext",externalIp:"172.16.5.5",...net}},
        {id:"nva-off",label:"App-1 → 172.16.5.5, check off",flow:{source:"app1",destination:"ext",externalIp:"172.16.5.5",...net,srcDestOff:true}}],
      verify:["aws ec2 describe-network-interfaces --network-interface-ids {instances.nva1.eni} --query \"NetworkInterfaces[0].SourceDestCheck\"",
        "aws ec2 modify-network-interface-attribute --network-interface-id {instances.nva1.eni} --no-source-dest-check  (the fix)"]},
  ];

  const byFlavor={hybrid,vpc};
  function forFlavor(id) {
    const packs=byFlavor[id]??hybrid;
    // "sg-app" → its first inbound rule with ports; "sg-app:sg-web" → its first inbound rule whose source is the group sg-web.
    const sgPort=(cfg,ref)=>{const [sgId,from]=String(ref).split(":");
      const r=(cfg.securityGroups??[]).find((g)=>g.id===sgId)?.inbound.find((x)=>x.ports&&(!from||x.source===from));return r?Number(r.ports.split("-")[0]):undefined;};
    const resolveFlow=(preset,cfg)=>{
      const {permit,replyTo,externalFrom,...flow}=preset.flow;
      const port=sgPort(cfg,permit??replyTo);
      // An outside address straight from the preset (Inside the VPC: 172.16.5.5 behind the appliance) passes through as flow.externalIp.
      const host=externalFrom&&((cfg.onprem?.hosts??[]).find((h)=>h.id===externalFrom)??(cfg.instances??[]).find((i)=>i.id===externalFrom));
      return {flavor:id,protocol:"TCP",traffic:"unicast",srcPort:51000,dstPort:443,
        ...(permit&&port?{dstPort:port}:{}),...(replyTo&&port?{srcPort:port,dstPort:51000}:{}),...(host?{externalIp:host.ip}:{}),...flow};
    };
    const endpointOk=id==="vpc"?(cfg,e)=>e==="ext"||(cfg.instances??[]).some((i)=>i.id===e)||(cfg.natGateways??[]).some((n)=>n.id===e)||(cfg.internet?.hosts??[]).some((h)=>h.id===e):
      (cfg,e)=>e==="ext"||(cfg.instances??[]).some((i)=>i.id===e)||(cfg.onprem?.hosts??[]).some((h)=>h.id===e)||(cfg.dns?.records??[]).some((r)=>r.id===e);
    const faultOk=(cfg,down)=>down===undefined||String(down).split("+").every((d)=>{const m=/^(dx|tunnel):(.+?)(\/[12])?$/.exec(d);
      return Boolean(m)&&(m[1]==="dx"?(cfg.dx?.connections??[]).some((c)=>c.id===m[2]):Boolean(m[3])&&(cfg.vpn?.connections??[]).some((c)=>c.id===m[2]));});
    const available=(preset,cfg)=>{
      const f=preset.flow;
      return f.source!==f.destination&&endpointOk(cfg,f.source)&&endpointOk(cfg,f.destination)&&faultOk(cfg,f.unavailableSpine)&&
        Lab.MISTAKES.every((k)=>!f[k]||Boolean(cfg.mistakes?.[k]))&&(!f.dnsPublic||Boolean(cfg.mistakes?.dnsPublic))&&
        (!(f.permit??f.replyTo)||sgPort(cfg,f.permit??f.replyTo)!==undefined)&&(!f.externalFrom||endpointOk(cfg,f.externalFrom));
    };
    // The objects a use case touches: its endpoints with their subnet, VPC, security groups, NACL and route table; the on-prem
    // hosts; and the hybrid links every walk crosses (VIFs, VPN connections, the transit gateways).
    function entitiesFor(useCase,cfg) {
      const out=new Map(), add=(type,id)=>{ if (id!==undefined) out.set(type+" "+id,{type,id}); };
      const inst=(i)=>{ if (!i) return; const sn=cfg.subnets.find((s)=>s.id===i.subnet);
        add("instances",i.id); add("subnets",sn.id); add("vpcs",sn.vpc); add("nacls",sn.nacl); add("routeTables",sn.routeTable); for (const g of i.sgs) add("securityGroups",g); };
      if (id==="vpc") {
        // Inside the VPC: the endpoints with their subnet objects, the gateways the walks cross, the Internet hosts.
        for (const p of useCase.presets.filter((p)=>available(p,cfg))) for (const e of [p.flow.source,p.flow.destination]) {
          inst((cfg.instances??[]).find((i)=>i.id===e));
          const n=(cfg.natGateways??[]).find((x)=>x.id===e);
          if (n) { add("natGateways",n.id); const sn=cfg.subnets.find((s)=>s.id===n.subnet); add("subnets",sn.id); add("nacls",sn.nacl); add("routeTables",sn.routeTable); }
          if ((cfg.internet?.hosts??[]).some((h)=>h.id===e)) add("internet/hosts",e);
          // The appliance a route points to (an outside address behind it).
          if (e==="ext") for (const t of cfg.routeTables) for (const r of t.routes) if (r.prefix&&r.prefix!=="0.0.0.0/0"&&cfg.instances.some((i)=>i.id===r.target)) inst(cfg.instances.find((i)=>i.id===r.target));
        }
        for (const g of cfg.igws??[]) add("igws",g.id);
        for (const n of cfg.natGateways??[]) add("natGateways",n.id);
        return [...out.values()];
      }
      for (const p of useCase.presets.filter((p)=>available(p,cfg))) for (const e of [p.flow.source,p.flow.destination,p.flow.externalFrom]) {
        const rec=(cfg.dns?.records??[]).find((r)=>r.id===e);
        inst(cfg.instances.find((i)=>i.id===e||(rec&&i.ip===rec.private)));
        if (cfg.onprem.hosts.some((h)=>h.id===e)) add("onprem/hosts",e);
      }
      for (const v of cfg.dx.vifs) add("dx/vifs",v.id);
      for (const c of cfg.vpn.connections) add("vpn/connections",c.id);
      for (const t of cfg.tgws) add("tgws",t.id);
      return [...out.values()];
    }
    return Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,entitiesFor});
  }

  return {forFlavor,schema,typeLabels};
})();

if (typeof module!=="undefined") module.exports=AwsPacks;
