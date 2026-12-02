"use strict";
// AWS pack: the sample hybrid lab and its validation. One lab for every flavor: an on-prem data centre (DC-1, AS 65010) with a
// generic core, zone-based firewall and CE router; a Direct Connect connection with a transit VIF (to DXGW-Hub and TGW-1) and a
// private VIF (to DXGW-Legacy and VGW-Legacy); two Site-to-Site VPN connections; TGW-1 with two route tables; VPC-App and VPC-Legacy.
// AWS resource IDs are config values, shown as they are; addresses use documentation ranges. Rules cite the spec (R1–R30).
const AwsConfig = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Flavors = typeof AwsFlavors!=="undefined" ? AwsFlavors : require("./flavors.js");
  const {ipNumber,parsePrefix,inPrefix,ipString}=Core.net;

  const allIn=(cidr)=>({rule:100,proto:"all",cidr,action:"allow"});
  const demo = {
    version:1, name:"DC-1 ↔ eu-central-1", region:"eu-central-1", account:"111122223333",
    onprem:{name:"DC-1", asn:65010, cidr:"10.10.0.0/16", dns:"10.10.0.53",
      hosts:[
        {id:"srv1",name:"App-Srv-1",ip:"10.10.20.15",vlan:20,mac:"00:50:56:0a:14:0f",device:"core1"},
        {id:"user1",name:"User-PC",ip:"10.10.30.25",vlan:30,mac:"00:50:56:0a:1e:19",device:"core1"},
        {id:"lab1",name:"Lab-Host",ip:"10.20.9.5",vlan:209,mac:"00:50:56:14:09:05",device:"core1"}],
      devices:[
        {id:"core1",name:"Core-1",role:"core",interfaces:[
          {id:"vlan20",name:"Vlan20",ip:"10.10.20.1/24",vlan:20},{id:"vlan30",name:"Vlan30",ip:"10.10.30.1/24",vlan:30},
          {id:"vlan209",name:"Vlan209",ip:"10.20.9.1/24",vlan:209},{id:"up",name:"Gi0/0/0",ip:"10.10.0.1/24",peer:"fw1"}]},
        {id:"fw1",name:"FW-1",role:"firewall",interfaces:[
          {id:"inside",name:"Gi0/0/0",ip:"10.10.0.2/24",zone:"INSIDE",peer:"core1"},
          {id:"dx",name:"Gi0/0/1",ip:"10.255.0.1/30",zone:"AWS-DX",peer:"ce1"},
          {id:"internet",name:"Gi0/0/2",ip:"198.51.100.10/24",zone:"INTERNET",gateway:"198.51.100.1"},
          {id:"tu1",name:"Tunnel1",ip:"169.254.10.2/30",zone:"AWS-VPN",vpn:"vpn-tgw",tunnel:1,peer:"192.0.2.10",mtu:1400,mss:1379,transform:"AES256-GCM-16"},
          {id:"tu2",name:"Tunnel2",ip:"169.254.11.2/30",zone:"AWS-VPN",vpn:"vpn-tgw",tunnel:2,peer:"192.0.2.20",mtu:1400,mss:1379,transform:"AES256-GCM-16"},
          {id:"tu3",name:"Tunnel3",ip:"169.254.12.2/30",zone:"AWS-VPN",vpn:"vpn-legacy",tunnel:1,peer:"192.0.2.30",mtu:1400,mss:1379,transform:"AES256-GCM-16"},
          {id:"tu4",name:"Tunnel4",ip:"169.254.13.2/30",zone:"AWS-VPN",vpn:"vpn-legacy",tunnel:2,peer:"192.0.2.40",mtu:1400,mss:1379,transform:"AES256-GCM-16"}]},
        {id:"ce1",name:"CE-1",role:"ce",interfaces:[
          {id:"down",name:"Gi0/0/0",ip:"10.255.0.2/30",peer:"fw1"},
          {id:"vif801",name:"Gi0/0/1.801",ip:"169.254.100.2/30",vlan:801,vif:"vif-transit",neighbor:"169.254.100.1",mtu:8500},
          {id:"vif802",name:"Gi0/0/1.802",ip:"169.254.101.2/30",vlan:802,vif:"vif-private",neighbor:"169.254.101.1",mtu:9001}]}],
      // BGP routes learned from AWS reach Core-1 by iBGP: over a VIF via CE-1 (local-pref 200), over a VPN via FW-1 (local-pref 100).
      bgp:[{path:"vif",via:"ce1",localPref:200},{path:"vpn",via:"fw1",localPref:100}],
      // Static routes: the Internet default, and a floating static route for the static VPN (AD 250, used only when BGP is gone).
      routes:[{prefix:"0.0.0.0/0",via:"fw1",exit:"internet",ad:1},{prefix:"10.50.0.0/16",via:"fw1",exit:"vpn:vpn-legacy",ad:250}],
      firewall:{device:"fw1",zones:["INSIDE","AWS-DX","AWS-VPN","INTERNET"],
        policies:[
          {from:"INSIDE",to:"AWS-DX",match:{dst:["10.20.0.0/16","10.50.0.0/16"],proto:["tcp","udp","icmp"]},action:"inspect"},
          {from:"INSIDE",to:"AWS-VPN",match:{dst:["10.20.0.0/16","10.50.0.0/16"],proto:["tcp","udp","icmp"]},action:"inspect"},
          {from:"AWS-DX",to:"INSIDE",match:{src:["10.20.0.0/16","10.50.0.0/16"],dst:["srv1"],proto:["tcp"],ports:[443]},action:"inspect"},
          {from:"AWS-VPN",to:"INSIDE",match:{src:["10.20.0.0/16","10.50.0.0/16"],dst:["srv1"],proto:["tcp"],ports:[443]},action:"inspect"},
          {from:"INSIDE",to:"INTERNET",match:{proto:["tcp"],ports:[80,443]},action:"inspect"}],
        pat:{from:"INSIDE",to:"INTERNET",interface:"internet"}},
      advertise:[
        {prefix:"10.10.0.0/16",path:"vif:vif-transit"},{prefix:"10.20.9.0/24",path:"vif:vif-transit"},
        {prefix:"10.10.0.0/16",path:"vif:vif-private"},{prefix:"10.20.9.0/24",path:"vif:vif-private"},
        {prefix:"10.10.0.0/16",path:"vpn:vpn-tgw"}]},
    dx:{
      connections:[{id:"dxcon1",awsId:"dxcon-0f10ab1c",name:"DX-FRA-1",location:"Frankfurt",bandwidth:"10Gbps",jumbo:true}],
      vifs:[
        {id:"vif-transit",awsId:"dxvif-0f11ab2c",type:"transit",connection:"dxcon1",vlan:801,mtu:8500,amazonIp:"169.254.100.1/30",customerIp:"169.254.100.2/30",customerAsn:65010,dxgw:"dxgw1"},
        {id:"vif-private",awsId:"dxvif-0f22ab2c",type:"private",connection:"dxcon1",vlan:802,mtu:9001,amazonIp:"169.254.101.1/30",customerIp:"169.254.101.2/30",customerAsn:65010,dxgw:"dxgw2"}],
      gateways:[
        {id:"dxgw1",awsId:"0c1d2e3f-4a5b-4c6d-8e7f-8a9b0c1d2e01",name:"DXGW-Hub",asn:64600,associations:[{to:"tgw1",allowed:["10.20.0.0/16"]}]},
        {id:"dxgw2",awsId:"0c1d2e3f-4a5b-4c6d-8e7f-8a9b0c1d2e02",name:"DXGW-Legacy",asn:64601,associations:[{to:"vgw1",allowed:["10.50.0.0/16"]}]}]},
    vpn:{
      customerGateways:[{id:"cgw1",awsId:"cgw-0c88a1b2c3d4e5f60",ip:"198.51.100.10",asn:65010}],
      connections:[
        {id:"vpn-tgw",awsId:"vpn-0b44a1b2c3d4e5f60",name:"VPN-TGW",cgw:"cgw1",attach:{tgw:"tgw1"},routing:"bgp",
          tunnels:[{outside:"192.0.2.10",inside:"169.254.10.0/30"},{outside:"192.0.2.20",inside:"169.254.11.0/30"}],ike:"ikev2",phase2:"AES256-GCM-16",natT:false},
        {id:"vpn-legacy",awsId:"vpn-0b55a1b2c3d4e5f60",name:"VPN-Legacy",cgw:"cgw1",attach:{vgw:"vgw1"},routing:"static",staticRoutes:["10.10.0.0/16"],
          tunnels:[{outside:"192.0.2.30",inside:"169.254.12.0/30"},{outside:"192.0.2.40",inside:"169.254.13.0/30"}],ike:"ikev2",phase2:"AES256-GCM-16",natT:false}]},
    tgws:[{id:"tgw1",awsId:"tgw-0c30a1b2c3d4e5f60",name:"TGW-1",asn:64512,
      routeTables:[
        {id:"rt-vpc",awsId:"tgw-rtb-0c31a1b2c3d4e5f60",name:"rt-vpc",static:[]},
        {id:"rt-onprem",awsId:"tgw-rtb-0c32a1b2c3d4e5f60",name:"rt-onprem",static:[]}],
      attachments:[
        {id:"att-vpc-app",awsId:"tgw-attach-0e01a1b2c3d4e5f60",type:"vpc",resource:"vpc-app",
          enis:[{subnet:"sn-tgw-a",ip:"10.20.0.4"},{subnet:"sn-tgw-b",ip:"10.20.0.20"}],routeTable:"rt-vpc",propagateTo:["rt-onprem"]},
        {id:"att-dxgw",awsId:"tgw-attach-0e02a1b2c3d4e5f60",type:"dxgw",resource:"dxgw1",routeTable:"rt-onprem",propagateTo:["rt-vpc"]},
        {id:"att-vpn",awsId:"tgw-attach-0e03a1b2c3d4e5f60",type:"vpn",resource:"vpn-tgw",routeTable:"rt-onprem",propagateTo:["rt-vpc"]}]}],
    vgws:[{id:"vgw1",awsId:"vgw-0b77a1b2c3d4e5f60",name:"VGW-Legacy",asn:64513,vpc:"vpc-legacy"}],
    vpcs:[
      {id:"vpc-app",awsId:"vpc-0a10b2c3d4e5f6a70",name:"VPC-App",cidr:"10.20.0.0/16"},
      {id:"vpc-legacy",awsId:"vpc-0a50b2c3d4e5f6a71",name:"VPC-Legacy",cidr:"10.50.0.0/16"}],
    subnets:[
      {id:"sn-tgw-a",awsId:"subnet-0a01b2c3d4e5f6a70",vpc:"vpc-app",name:"tgw-a",cidr:"10.20.0.0/28",az:"eu-central-1a",routeTable:"rtb-app",nacl:"acl-tgw"},
      {id:"sn-tgw-b",awsId:"subnet-0a02b2c3d4e5f6a70",vpc:"vpc-app",name:"tgw-b",cidr:"10.20.0.16/28",az:"eu-central-1b",routeTable:"rtb-app",nacl:"acl-tgw"},
      {id:"sn-app-a",awsId:"subnet-0a11b2c3d4e5f6a70",vpc:"vpc-app",name:"app-a",cidr:"10.20.1.0/24",az:"eu-central-1a",routeTable:"rtb-app",nacl:"acl-app"},
      {id:"sn-app-b",awsId:"subnet-0a12b2c3d4e5f6a70",vpc:"vpc-app",name:"app-b",cidr:"10.20.2.0/24",az:"eu-central-1b",routeTable:"rtb-app-b",nacl:"acl-app"},
      // Inside the VPC: a public subnet (Web-1, the NAT gateway, NVA-1) and a database subnet.
      {id:"sn-pub-a",awsId:"subnet-0a13b2c3d4e5f6a70",vpc:"vpc-app",name:"pub-a",cidr:"10.20.10.0/24",az:"eu-central-1a",routeTable:"rtb-pub",nacl:"acl-pub"},
      {id:"sn-db-a",awsId:"subnet-0a14b2c3d4e5f6a70",vpc:"vpc-app",name:"db-a",cidr:"10.20.20.0/24",az:"eu-central-1a",routeTable:"rtb-app",nacl:"acl-db"},
      {id:"sn-leg-a",awsId:"subnet-0a51b2c3d4e5f6a71",vpc:"vpc-legacy",name:"leg-a",cidr:"10.50.1.0/24",az:"eu-central-1a",routeTable:"rtb-legacy",nacl:"acl-legacy"}],
    routeTables:[
      {id:"rtb-app",awsId:"rtb-0a71b2c3d4e5f6a70",vpc:"vpc-app",routes:[{prefix:"10.10.0.0/16",target:"tgw1"},{prefix:"0.0.0.0/0",target:"nat-a"},{prefix:"172.16.0.0/16",target:"nva1"}],propagate:[]},
      // app-b keeps a default route to the IGW although App-3 has no public address: the "public route, private address" trap.
      {id:"rtb-app-b",awsId:"rtb-0a72b2c3d4e5f6a70",vpc:"vpc-app",routes:[{prefix:"10.10.0.0/16",target:"tgw1"},{prefix:"0.0.0.0/0",target:"igw1"}],propagate:[]},
      {id:"rtb-pub",awsId:"rtb-0a73b2c3d4e5f6a70",vpc:"vpc-app",routes:[{prefix:"0.0.0.0/0",target:"igw1"}],propagate:[]},
      {id:"rtb-legacy",awsId:"rtb-0a75b2c3d4e5f6a71",vpc:"vpc-legacy",routes:[],propagate:["vgw1"]}],
    nacls:[
      {id:"acl-app",awsId:"acl-0a81b2c3d4e5f6a70",vpc:"vpc-app",
        inbound:[{rule:100,proto:"tcp",ports:"443",cidr:"10.10.0.0/16",action:"allow"},{rule:110,proto:"tcp",ports:"1024-65535",cidr:"0.0.0.0/0",action:"allow"},
          {rule:120,proto:"icmp",cidr:"10.10.0.0/16",action:"allow"},
          {rule:130,proto:"udp",ports:"53",cidr:"10.10.0.0/16",action:"allow"},{rule:140,proto:"tcp",ports:"53",cidr:"10.10.0.0/16",action:"allow"}],
        outbound:[allIn("0.0.0.0/0")]},
      // acl-pub: rule 90 denies a scanner before rule 100 allows HTTPS (first match by number, R13); 110 lets replies and the NAT
      // gateway's return traffic in (ephemeral 1024-65535); 120 allows the VPC.
      {id:"acl-pub",awsId:"acl-0a83b2c3d4e5f6a70",vpc:"vpc-app",
        inbound:[{rule:90,proto:"all",cidr:"192.0.2.66/32",action:"deny"},{rule:100,proto:"tcp",ports:"443",cidr:"0.0.0.0/0",action:"allow"},
          {rule:110,proto:"tcp",ports:"1024-65535",cidr:"0.0.0.0/0",action:"allow"},{rule:120,proto:"all",cidr:"10.20.0.0/16",action:"allow"}],
        outbound:[allIn("0.0.0.0/0")]},
      {id:"acl-db",awsId:"acl-0a84b2c3d4e5f6a70",vpc:"vpc-app",inbound:[{rule:100,proto:"tcp",ports:"5432",cidr:"10.20.0.0/16",action:"allow"}],outbound:[allIn("0.0.0.0/0")]},
      {id:"acl-tgw",awsId:"acl-0a82b2c3d4e5f6a70",vpc:"vpc-app",inbound:[allIn("0.0.0.0/0")],outbound:[allIn("0.0.0.0/0")]},
      {id:"acl-legacy",awsId:"acl-0a85b2c3d4e5f6a71",vpc:"vpc-legacy",
        inbound:[{rule:100,proto:"tcp",ports:"443",cidr:"10.10.0.0/16",action:"allow"},{rule:110,proto:"tcp",ports:"1024-65535",cidr:"0.0.0.0/0",action:"allow"}],
        outbound:[allIn("0.0.0.0/0")]}],
    securityGroups:[
      {id:"sg-app",awsId:"sg-0a91b2c3d4e5f6a70",vpc:"vpc-app",name:"sg-app",
        inbound:[{proto:"tcp",ports:"443",source:"10.10.0.0/16"},{proto:"icmp",source:"10.10.0.0/16"},{proto:"tcp",ports:"8080",source:"sg-web"},{proto:"tcp",ports:"443",source:"sg-app"}],
        outbound:[{proto:"all",dest:"0.0.0.0/0"}]},
      {id:"sg-web",awsId:"sg-0a96b2c3d4e5f6a70",vpc:"vpc-app",name:"sg-web",inbound:[{proto:"tcp",ports:"443",source:"0.0.0.0/0"}],outbound:[{proto:"all",dest:"0.0.0.0/0"}]},
      {id:"sg-db",awsId:"sg-0a97b2c3d4e5f6a70",vpc:"vpc-app",name:"sg-db",inbound:[{proto:"tcp",ports:"5432",source:"sg-app"}],outbound:[{proto:"all",dest:"0.0.0.0/0"}]},
      {id:"sg-nva",awsId:"sg-0a98b2c3d4e5f6a70",vpc:"vpc-app",name:"sg-nva",inbound:[{proto:"all",source:"10.20.0.0/16"}],outbound:[{proto:"all",dest:"0.0.0.0/0"}]},
      {id:"sg-legacy",awsId:"sg-0a95b2c3d4e5f6a71",vpc:"vpc-legacy",name:"sg-legacy",
        inbound:[{proto:"tcp",ports:"443",source:"10.10.0.0/16"},{proto:"tcp",ports:"22",source:"10.10.0.0/16"}],outbound:[{proto:"all",dest:"0.0.0.0/0"}]},
      {id:"sg-resolver",awsId:"sg-0a93b2c3d4e5f6a70",vpc:"vpc-app",name:"sg-resolver",
        inbound:[{proto:"udp",ports:"53",source:"10.10.0.0/16"},{proto:"tcp",ports:"53",source:"10.10.0.0/16"}],outbound:[{proto:"all",dest:"0.0.0.0/0"}]}],
    instances:[
      {id:"app1",awsId:"i-0a61b2c3d4e5f6a70",name:"App-1",subnet:"sn-app-a",ip:"10.20.1.10",eni:"eni-0d61a2b3c4d5e6f70",mac:"02:1a:2b:3c:4d:61",sgs:["sg-app"],srcDestCheck:true,mtu:9001,os:"linux"},
      {id:"app2",awsId:"i-0a62b2c3d4e5f6a70",name:"App-2",subnet:"sn-app-a",ip:"10.20.1.11",eni:"eni-0d62a2b3c4d5e6f70",mac:"02:1a:2b:3c:4d:62",sgs:["sg-app"],srcDestCheck:true,mtu:9001,os:"linux"},
      {id:"web1",awsId:"i-0a63b2c3d4e5f6a70",name:"Web-1",subnet:"sn-pub-a",ip:"10.20.10.20",publicIp:"203.0.113.20",eni:"eni-0d63a2b3c4d5e6f70",mac:"02:1a:2b:3c:4d:20",sgs:["sg-web"],srcDestCheck:true,mtu:9001,os:"linux"},
      {id:"db1",awsId:"i-0a64b2c3d4e5f6a70",name:"DB-1",subnet:"sn-db-a",ip:"10.20.20.10",eni:"eni-0d64a2b3c4d5e6f70",mac:"02:1a:2b:3c:4d:30",sgs:["sg-db"],srcDestCheck:true,mtu:9001,os:"linux"},
      {id:"app3",awsId:"i-0a65b2c3d4e5f6a70",name:"App-3",subnet:"sn-app-b",ip:"10.20.2.30",eni:"eni-0d65a2b3c4d5e6f70",mac:"02:1a:2b:3c:4d:65",sgs:["sg-app"],srcDestCheck:true,mtu:9001,os:"linux"},
      // NVA-1: an appliance the route table sends 172.16.0.0/16 to; its source/destination check is still on (R22).
      {id:"nva1",awsId:"i-0a66b2c3d4e5f6a70",name:"NVA-1",subnet:"sn-pub-a",ip:"10.20.10.60",eni:"eni-0d66a2b3c4d5e6f70",mac:"02:1a:2b:3c:4d:66",sgs:["sg-nva"],srcDestCheck:true,mtu:9001,os:"linux"},
      {id:"legacy1",awsId:"i-0a51b2c3d4e5f6a71",name:"Legacy-1",subnet:"sn-leg-a",ip:"10.50.1.20",eni:"eni-0d51a2b3c4d5e6f71",mac:"02:1a:2b:3c:50:14",sgs:["sg-legacy"],srcDestCheck:true,mtu:9001,os:"linux"}],
    // DNS: one name with a private answer (private hosted zone) and a public one (public zone); the Resolver inbound endpoint.
    dns:{records:[{id:"app-dns",name:"app.corp.example",private:"10.20.1.10",public:"203.0.113.30"}],
      resolver:{inbound:["10.20.1.53","10.20.2.53"],securityGroup:"sg-resolver",domain:"corp.example"}},
    // Inside the VPC: the internet gateway (one-to-one NAT for public addresses, R20) and a public NAT gateway with its Elastic IP (R21).
    igws:[{id:"igw1",awsId:"igw-0c11a2b3c4d5e6f70",name:"IGW-1",vpc:"vpc-app"}],
    natGateways:[{id:"nat-a",awsId:"nat-0a21b2c3d4e5f6a70",name:"NAT-A",subnet:"sn-pub-a",ip:"10.20.10.50",eip:"203.0.113.40",allocation:"eipalloc-0e41a2b3c4d5e6f70",eni:"eni-0d71a2b3c4d5e6f70"}],
    internet:{hosts:[{id:"client1",name:"Client",ip:"192.0.2.7"},{id:"scan1",name:"Scanner",ip:"192.0.2.66"}]},
    // Mistakes: applied only when the matching option is set; the sample itself is healthy.
    mistakes:{
      staticOverride:{routeTable:"rt-vpc",prefix:"10.10.0.0/16",attachment:"att-vpn"},
      specificOverVpn:{prefix:"10.10.20.0/24",path:"vpn:vpn-tgw"},
      noPropagation:{routeTable:"rt-vpc",attachments:["att-dxgw","att-vpn"]},
      blackhole:{routeTable:"rt-vpc",prefix:"10.10.20.0/24"},
      strictNacl:{nacl:"acl-app",outbound:[{rule:100,proto:"tcp",ports:"443",cidr:"10.10.0.0/16",action:"allow"}]},
      dnsPublic:{forward:"internet"}}
  };

  const cidrText=(p)=>ipString(p.network)+"/"+p.length;
  const overlap=(a,b)=>{const x=parsePrefix(a),y=parsePrefix(b);return inPrefix(x,y.network)||inPrefix(y,x.network);};
  const covers=(outer,inner)=>{const o=parsePrefix(outer),i=parsePrefix(inner);return i.length>=o.length&&inPrefix(o,i.network);};
  // VPN inside CIDRs AWS reserves (R8).
  const reservedInside=["169.254.0.0/30","169.254.1.0/30","169.254.2.0/30","169.254.3.0/30","169.254.4.0/30","169.254.5.0/30","169.254.169.252/30"];

  function validate(cfg) {
    const check=(t,m)=>{if(!t)throw new Error(m);};
    const text=(v,max=80)=>typeof v==="string"&&v.trim().length>0&&v.length<=max;
    const integer=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
    const ipv4=(v)=>ipNumber(v)!==null;
    const prefix=(v)=>{const p=parsePrefix(v);return Boolean(p)&&p.network===p.ip;};
    const list=(v,where,min=0,max=200)=>{check(Array.isArray(v)&&v.length>=min&&v.length<=max,where+": expected a list of "+min+"–"+max+" entries.");return v;};
    const idOk=(id)=>typeof id==="string"&&/^[a-zA-Z][\w.-]{0,40}$/.test(id);
    check(cfg&&cfg.version===1&&text(cfg.name),"Use version 1 and a name.");
    check(text(cfg.region,32)&&/^\d{12}$/.test(String(cfg.account)),"region and a 12-digit account are required.");
    const O=cfg.onprem, DX=cfg.dx, V=cfg.vpn;
    check(O&&DX&&V,"The lab needs onprem, dx and vpn sections.");
    const index={};
    // One ID space for every object a walk or the mapper names (find and applyValues rely on it).
    const seen=new Set();
    const register=(key,items,where)=>{
      list(items,where);
      for (const i of items) {
        check(i&&idOk(i.id),where+": each entry needs an ID (letters, digits, - _ .).");
        check(!seen.has(i.id),"Duplicate ID "+i.id+" ("+where+").");
        seen.add(i.id);
      }
      index[key]=new Map(items.map((i)=>[i.id,i]));
    };
    register("onpremHosts",O.hosts,"onprem.hosts"); register("onpremDevices",O.devices,"onprem.devices");
    register("dxcons",DX.connections,"dx.connections"); register("vifs",DX.vifs,"dx.vifs"); register("dxgws",DX.gateways,"dx.gateways");
    register("cgws",V.customerGateways,"vpn.customerGateways"); register("vpns",V.connections,"vpn.connections");
    register("tgws",list(cfg.tgws,"tgws"),"tgws"); register("vgws",list(cfg.vgws,"vgws"),"vgws");
    register("vpcs",list(cfg.vpcs,"vpcs",1),"vpcs"); register("subnets",list(cfg.subnets,"subnets",1),"subnets");
    register("routeTables",list(cfg.routeTables,"routeTables",1),"routeTables"); register("nacls",list(cfg.nacls,"nacls",1),"nacls");
    register("sgs",list(cfg.securityGroups,"securityGroups",1),"securityGroups"); register("instances",list(cfg.instances,"instances",1),"instances");
    // Optional (Inside the VPC): internet gateways, NAT gateways, Internet hosts.
    register("igws",cfg.igws??[],"igws"); register("natGateways",cfg.natGateways??[],"natGateways"); register("internetHosts",cfg.internet?.hosts??[],"internet.hosts");
    register("tgwRts",cfg.tgws.flatMap((t)=>list(t.routeTables,"tgws "+t.id+".routeTables")),"TGW route tables");
    register("attachments",cfg.tgws.flatMap((t)=>list(t.attachments,"tgws "+t.id+".attachments")),"TGW attachments");
    check(index.onpremDevices.size===3&&["core","firewall","ce"].every((r)=>O.devices.filter((d)=>d.role===r).length===1),"onprem.devices: one core, one firewall and one ce.");
    const mac=(v)=>typeof v==="string"&&/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(v);

    // ---- On-prem ----
    check(integer(O.asn,1,4294967295)&&prefix(O.cidr)&&ipv4(O.dns),"onprem needs an asn, a cidr and a dns server address.");
    for (const d of O.devices) {
      check(text(d.name,32),"onprem device "+d.id+" needs a name.");
      list(d.interfaces,"onprem device "+d.id+".interfaces",1);
      for (const i of d.interfaces) check(text(i.id,32)&&text(i.name,32)&&parsePrefix(i.ip),d.name+": each interface needs an id, a name and an address/length.");
    }
    const coreDev=O.devices.find((d)=>d.role==="core"), fwDev=O.devices.find((d)=>d.role==="firewall"), ceDev=O.devices.find((d)=>d.role==="ce");
    for (const h of O.hosts) {
      check(text(h.name,32)&&ipv4(h.ip)&&integer(h.vlan,1,4094),"onprem host "+h.id+" needs a name, an IPv4 address and a VLAN.");
      check(mac(h.mac),"onprem host "+h.id+": the MAC is written in colon form (00:50:56:0a:14:0f).");
      const svi=coreDev.interfaces.find((i)=>i.vlan===h.vlan);
      check(svi&&inPrefix(parsePrefix(svi.ip),ipNumber(h.ip)),"onprem host "+h.name+" ("+h.ip+") is not inside the "+coreDev.name+" SVI for VLAN "+h.vlan+".");
    }
    list(O.bgp,"onprem.bgp",1,2); list(O.routes,"onprem.routes");
    for (const b of O.bgp) check(["vif","vpn"].includes(b.path)&&index.onpremDevices.has(b.via)&&integer(b.localPref,0,4294967295),"onprem.bgp: path vif or vpn, via a device, localPref.");
    for (const r of O.routes) check(prefix(r.prefix)&&index.onpremDevices.has(r.via)&&integer(r.ad,1,255),"onprem.routes "+r.prefix+": a prefix, via a device and an AD.");
    const F=O.firewall;
    check(F&&F.device===fwDev.id&&Array.isArray(F.zones),"onprem.firewall names the firewall device and its zones.");
    for (const i of fwDev.interfaces) check(F.zones.includes(i.zone),fwDev.name+" "+i.name+": zone "+i.zone+" is not in onprem.firewall.zones.");
    for (const p of list(F.policies,"onprem.firewall.policies",1)) {
      check(F.zones.includes(p.from)&&F.zones.includes(p.to)&&["inspect","pass","drop"].includes(p.action),"onprem.firewall policy "+p.from+"→"+p.to+": known zones and inspect, pass or drop.");
      for (const k of ["src","dst"]) check((p.match?.[k]??[]).every((v)=>prefix(v)||index.onpremHosts.has(v)),"onprem.firewall policy "+p.from+"→"+p.to+": "+k+" lists prefixes or on-prem host IDs.");
    }
    // Advertised prefixes and the 100-route quota per BGP session on a VIF (R12).
    const count=new Map();
    for (const a of list(O.advertise,"onprem.advertise",0,1000)) {
      check(prefix(a.prefix),"onprem.advertise: "+a.prefix+" is not a prefix.");
      const m=/^(vif|vpn):(.+)$/.exec(String(a.path));
      check(m&&(m[1]==="vif"?index.vifs.has(m[2]):index.vpns.has(m[2])),"onprem.advertise "+a.prefix+": path "+a.path+" names no VIF or VPN connection.");
      count.set(a.path,(count.get(a.path)??0)+1);
    }
    for (const [path,n] of count) check(!path.startsWith("vif:")||n<=100,"onprem.advertise: "+n+" prefixes on "+path+". Above 100 prefixes per BGP session on a private or transit VIF, AWS sets the session to idle (DOWN) (R12).");

    // ---- Direct Connect ----
    for (const c of DX.connections) check(text(c.name,32)&&text(c.awsId,40),"dx connection "+c.id+" needs a name and an awsId.");
    for (const v of DX.vifs) {
      check(index.dxcons.has(v.connection),"VIF "+v.id+": connection "+v.connection+" does not exist.");
      check(v.type==="private"||v.type==="transit","VIF "+v.id+": type private or transit.");
      check(integer(v.vlan,1,4094),"VIF "+v.id+": VLAN 1-4094.");
      check(v.type==="private"?[1500,9001].includes(v.mtu):[1500,8500].includes(v.mtu),"VIF "+v.id+": a "+v.type+" VIF has MTU "+(v.type==="private"?"1500 or 9001":"1500 or 8500")+" (R6).");
      const a=parsePrefix(v.amazonIp), c=parsePrefix(v.customerIp);
      check(a&&c&&a.length>=29&&a.length===c.length&&a.network===c.network&&a.ip!==c.ip,"VIF "+v.id+": amazonIp and customerIp are two addresses of the same /30 or /29.");
      const g=index.dxgws.get(v.dxgw);
      check(g,"VIF "+v.id+": DXGW "+v.dxgw+" does not exist.");
      // A transit VIF reaches a TGW association, a private VIF a VGW association (≈ 3: the sample keeps the two on separate DXGWs).
      check(g.associations.some((x)=>v.type==="transit"?index.tgws.has(x.to):index.vgws.has(x.to)),"VIF "+v.id+": a "+v.type+" VIF needs a DXGW associated with a "+(v.type==="transit"?"transit gateway":"virtual private gateway")+".");
    }
    for (const c of DX.connections) {
      const vlans=DX.vifs.filter((v)=>v.connection===c.id).map((v)=>v.vlan);
      for (const n of vlans) check(vlans.filter((x)=>x===n).length===1,"VLAN "+n+" is used twice on "+c.id+".");
    }
    for (const g of DX.gateways) {
      check(text(g.name,32)&&integer(g.asn,1,4294967295),"DXGW "+g.id+" needs a name and an ASN.");
      for (const a of list(g.associations,"DXGW "+g.id+".associations")) {
        const tgw=index.tgws.get(a.to), vgw=index.vgws.get(a.to);
        check(tgw||vgw,"DXGW "+g.name+": association to "+a.to+", which is neither a TGW nor a VGW.");
        check((tgw??vgw).asn!==g.asn,"DXGW "+g.name+" ASN "+g.asn+" and "+(tgw??vgw).name+" ASN "+(tgw??vgw).asn+" must differ (R11).");
        check(list(a.allowed,"DXGW "+g.name+" allowed prefixes",1).every(prefix),"DXGW "+g.name+": allowed prefixes are CIDRs.");
      }
      const tg=g.associations.filter((a)=>index.tgws.has(a.to));
      for (const [i,a] of tg.entries()) for (const b of tg.slice(i+1)) for (const x of a.allowed) for (const y of b.allowed)
        check(!overlap(x,y),"DXGW "+g.name+": allowed prefixes "+x+" and "+y+" of two TGWs overlap (R10).");
    }

    // ---- Site-to-Site VPN (R8) ----
    for (const g of V.customerGateways) check(ipv4(g.ip)&&integer(g.asn,1,4294967295),"customer gateway "+g.id+" needs an IP and an ASN.");
    const insideBy=new Map();
    for (const c of V.connections) {
      check(index.cgws.has(c.cgw),"VPN "+c.id+": customer gateway "+c.cgw+" does not exist.");
      const to=c.attach?.tgw??c.attach?.vgw;
      check(c.attach?.tgw?index.tgws.has(to):index.vgws.has(to),"VPN "+c.id+": attach to an existing tgw or vgw.");
      check(c.routing==="bgp"||c.routing==="static","VPN "+c.id+": routing bgp or static.");
      check(c.routing!=="static"||(Array.isArray(c.staticRoutes)&&c.staticRoutes.length&&c.staticRoutes.every(prefix)),"VPN "+c.id+": static routing needs staticRoutes.");
      check(Array.isArray(c.tunnels)&&c.tunnels.length===2,"VPN "+c.id+": a Site-to-Site VPN connection has exactly two tunnels.");
      check(["ikev1","ikev2"].includes(c.ike),"VPN "+c.id+": ike is ikev1 or ikev2.");
      for (const t of c.tunnels) {
        const p=parsePrefix(t.inside);
        check(ipv4(t.outside),"VPN "+c.id+": each tunnel needs an outside address.");
        check(p&&p.length===30&&p.network===p.ip&&inPrefix(parsePrefix("169.254.0.0/16"),p.network),"VPN "+c.id+": tunnel inside CIDR "+t.inside+" must be a /30 from 169.254.0.0/16 (R8).");
        check(!reservedInside.includes(t.inside),"VPN "+c.id+": tunnel inside CIDR "+t.inside+" is reserved by AWS (R8).");
        const key=to+" "+t.inside;
        check(!insideBy.has(key),"VPN "+c.id+": tunnel inside CIDR "+t.inside+" is used twice on "+to+" (R8).");
        insideBy.set(key,c.id);
      }
    }

    // Tunnels and CE sub-interfaces mirror the AWS side: the same VLAN, addresses and peers on both ends.
    for (const t of fwDev.interfaces.filter((i)=>i.vpn)) {
      const vpn=index.vpns.get(t.vpn);
      check(vpn&&(t.tunnel===1||t.tunnel===2),fwDev.name+" "+t.name+": vpn "+t.vpn+" and tunnel 1 or 2.");
      const aws=vpn.tunnels?.[t.tunnel-1];
      check(aws&&aws.outside===t.peer&&inPrefix(parsePrefix(aws.inside),ipNumber(t.ip.split("/")[0])),fwDev.name+" "+t.name+": the peer "+t.peer+" and inside address must match tunnel "+t.tunnel+" of "+t.vpn+".");
      check(integer(t.mtu,576,1446)&&integer(t.mss,500,1406),fwDev.name+" "+t.name+": ip mtu at most 1446 and adjust-mss at most 1406, the Site-to-Site VPN maxima (R7).");
    }
    for (const s of ceDev.interfaces.filter((i)=>i.vif)) {
      const vif=index.vifs.get(s.vif);
      check(vif,ceDev.name+" "+s.name+": VIF "+s.vif+" does not exist.");
      check(s.vlan===vif.vlan,ceDev.name+" "+s.name+" uses VLAN "+s.vlan+", but VIF "+vif.id+" uses "+vif.vlan+".");
      check(s.ip===vif.customerIp&&s.neighbor===vif.amazonIp.split("/")[0]&&s.mtu===vif.mtu,ceDev.name+" "+s.name+": address, neighbor and MTU must match VIF "+vif.id+".");
    }
    // ---- VPCs, subnets (R19), route tables, NACLs, security groups, instances ----
    for (const v of cfg.vpcs) {
      const p=parsePrefix(v.cidr);
      check(text(v.name,32)&&prefix(v.cidr)&&p.length>=16&&p.length<=28,"VPC "+v.id+": a name and a CIDR from /16 to /28.");
    }
    index.vpcSubnets=new Map(cfg.vpcs.map((v)=>[v.id,[]]));
    for (const s of cfg.subnets) {
      const v=index.vpcs.get(s.vpc), p=parsePrefix(s.cidr);
      check(v,"subnet "+s.id+": VPC "+s.vpc+" does not exist.");
      check(prefix(s.cidr)&&p.length>=16&&p.length<=28,"subnet "+s.id+": a subnet is /16 to /28 (R19).");
      check(covers(v.cidr,s.cidr),"subnet "+s.id+" ("+s.cidr+") is outside VPC "+v.id+" ("+v.cidr+").");
      for (const o of index.vpcSubnets.get(v.id)) check(!overlap(o.cidr,s.cidr),"subnet "+s.id+" ("+s.cidr+") overlaps "+o.id+" ("+o.cidr+").");
      index.vpcSubnets.get(v.id).push(s);
      const rt=index.routeTables.get(s.routeTable), acl=index.nacls.get(s.nacl);
      check(rt&&rt.vpc===s.vpc,"subnet "+s.id+": route table "+s.routeTable+" does not exist in "+s.vpc+".");
      check(acl&&acl.vpc===s.vpc,"subnet "+s.id+": network ACL "+s.nacl+" does not exist in "+s.vpc+".");
      check(text(s.az,32),"subnet "+s.id+" needs an az.");
    }
    const target=(t)=>index.tgws.has(t)||index.vgws.has(t)||index.instances.has(t)||(cfg.natGateways??[]).some((n)=>n.id===t)||(cfg.igws??[]).some((n)=>n.id===t)||(cfg.peerings??[]).some((n)=>n.id===t)||(cfg.endpoints??[]).some((n)=>n.id===t);
    for (const r of cfg.routeTables) {
      check(index.vpcs.has(r.vpc),"route table "+r.id+": VPC "+r.vpc+" does not exist.");
      for (const x of list(r.routes,"route table "+r.id+".routes")) {
        check(prefix(x.prefix)||text(x.prefixList,40),"route table "+r.id+": each route needs a prefix (or prefixList).");
        check(target(x.target),"route table "+r.id+": target "+x.target+" does not exist.");
      }
      for (const g of list(r.propagate??[],"route table "+r.id+".propagate")) check(index.vgws.get(g)?.vpc===r.vpc,"route table "+r.id+": propagation from "+g+", which is not the VGW of "+r.vpc+".");
    }
    // NACL rule numbers 1-32766, unique per direction (≈ 6).
    const ruleOk=(x)=>integer(x.rule,1,32766)&&["tcp","udp","icmp","all"].includes(x.proto)&&prefix(x.cidr)&&["allow","deny"].includes(x.action)&&(x.ports===undefined||/^\d+(-\d+)?$/.test(x.ports));
    const naclRules=(n,dir,rules)=>{
      for (const x of list(rules,"network ACL "+n.id+"."+dir)) check(ruleOk(x),"network ACL "+n.id+" "+dir+" rule "+x.rule+": rule 1-32766, proto tcp/udp/icmp/all, ports, cidr, allow or deny.");
      const nums=rules.map((x)=>x.rule);
      check(new Set(nums).size===nums.length,"network ACL "+n.id+": rule numbers are unique per direction.");
    };
    for (const n of cfg.nacls) { check(index.vpcs.has(n.vpc),"network ACL "+n.id+": VPC "+n.vpc+" does not exist."); naclRules(n,"inbound",n.inbound); naclRules(n,"outbound",n.outbound); }
    for (const g of cfg.securityGroups) {
      check(index.vpcs.has(g.vpc)&&text(g.name,64),"security group "+g.id+": a VPC and a name.");
      for (const [dir,key] of [["inbound","source"],["outbound","dest"]]) for (const x of list(g[dir],"security group "+g.id+"."+dir)) {
        check(["tcp","udp","icmp","all"].includes(x.proto)&&(x.ports===undefined||/^\d+(-\d+)?$/.test(x.ports)),"security group "+g.id+" "+dir+": proto and ports.");
        check(prefix(x[key])||index.sgs.get(x[key])?.vpc===g.vpc,"security group "+g.id+" "+dir+": "+key+" "+x[key]+" is neither a CIDR nor a security group of "+g.vpc+".");
      }
    }
    const reserved=(s,ip)=>{
      const p=parsePrefix(s.cidr), n=ipNumber(ip)-p.network;
      return n===0?"the network address":n===1?"reserved for the VPC router":n===2?"reserved for the Amazon-provided DNS":n===3?"reserved by AWS for future use":n===p.size-1?"the last address (a VPC has no broadcast, but AWS reserves it)":null;
    };
    const ips=new Map();
    for (const i of cfg.instances) {
      const s=index.subnets.get(i.subnet);
      check(text(i.name,32)&&s,"instance "+i.id+": a name and an existing subnet.");
      check(ipv4(i.ip)&&inPrefix(parsePrefix(s.cidr),ipNumber(i.ip)),"instance "+i.name+": "+i.ip+" is not inside subnet "+s.id+" ("+s.cidr+").");
      const why=reserved(s,i.ip);
      check(!why,"instance "+i.name+": "+i.ip+" is "+why+" in subnet "+s.id+" (R19).");
      check(!ips.has(s.vpc+" "+i.ip),"instance "+i.name+": "+i.ip+" is used twice in "+s.vpc+".");
      ips.set(s.vpc+" "+i.ip,i);
      check(mac(i.mac),"instance "+i.name+": the ENI MAC is written in colon form, as AWS prints it (R30).");
      check(text(i.eni,40)&&text(i.awsId,40)&&integer(i.mtu,576,9001),"instance "+i.name+": eni, awsId and mtu.");
      for (const g of list(i.sgs,"instance "+i.name+".sgs",1,5)) check(index.sgs.get(g)?.vpc===s.vpc,"instance "+i.name+": security group "+g+" does not exist in "+s.vpc+".");
      check(i.srcDestCheck===undefined||typeof i.srcDestCheck==="boolean","instance "+i.name+": srcDestCheck is true or false (R22).");
    }
    // ---- Internet gateways, NAT gateways (R20, R21) and public addresses: each public address maps to one private address ----
    const pubs=new Map(), pub=(ip,who)=>{ check(ipv4(ip),who+": "+ip+" is not an IPv4 address."); check(!pubs.has(ip),"Public address "+ip+" is used twice ("+pubs.get(ip)+", "+who+")."); pubs.set(ip,who); };
    for (const g of index.igws.values()) {
      check(text(g.name,32)&&text(g.awsId,40)&&index.vpcs.has(g.vpc),"internet gateway "+g.id+": a name, an awsId and an existing VPC.");
      check([...index.igws.values()].filter((x)=>x.vpc===g.vpc).length===1,"VPC "+g.vpc+" has more than one internet gateway (one per VPC).");
    }
    for (const n of index.natGateways.values()) {
      const s=index.subnets.get(n.subnet);
      check(text(n.name,32)&&text(n.awsId,40)&&text(n.eni,40)&&s,"NAT gateway "+n.id+": a name, an awsId, an eni and an existing subnet.");
      check(ipv4(n.ip)&&inPrefix(parsePrefix(s.cidr),ipNumber(n.ip)),"NAT gateway "+n.name+": "+n.ip+" is not inside subnet "+s.id+" ("+s.cidr+").");
      const why=reserved(s,n.ip);
      check(!why,"NAT gateway "+n.name+": "+n.ip+" is "+why+" in subnet "+s.id+" (R19).");
      check(!ips.has(s.vpc+" "+n.ip),"NAT gateway "+n.name+": "+n.ip+" is used by "+ips.get(s.vpc+" "+n.ip)?.name+".");
      check([...index.igws.values()].some((g)=>g.vpc===s.vpc),"NAT gateway "+n.name+": a public NAT gateway needs an internet gateway in its VPC.");
      pub(n.eip,"NAT gateway "+n.name);
    }
    for (const i of cfg.instances) if (i.publicIp!==undefined) pub(i.publicIp,"instance "+i.name);
    for (const h of index.internetHosts.values()) {
      check(text(h.name,32)&&ipv4(h.ip)&&!cfg.vpcs.some((v)=>inPrefix(parsePrefix(v.cidr),ipNumber(h.ip))),"internet host "+h.id+": a name and an IPv4 address outside every VPC.");
      // An Internet host is not on a subnet the data centre is connected to (it would be reached on-prem, not through AWS).
      for (const d of O.devices) for (const i of d.interfaces) check(!inPrefix(parsePrefix(i.ip),ipNumber(h.ip)),"internet host "+h.id+": "+h.ip+" is inside "+d.name+" "+i.name+" ("+i.ip+"), an on-prem connected subnet.");
    }
    // ---- Transit gateways (R4) and VGWs ----
    for (const t of cfg.tgws) {
      check(text(t.name,32)&&integer(t.asn,1,4294967295),"TGW "+t.id+" needs a name and an ASN.");
      const rts=new Set(t.routeTables.map((r)=>r.id)), atts=new Set(t.attachments.map((a)=>a.id));
      for (const a of t.attachments) {
        check(["vpc","dxgw","vpn"].includes(a.type),"TGW "+t.name+": attachment "+a.id+" is vpc, dxgw or vpn.");
        check(a.type==="vpc"?index.vpcs.has(a.resource):a.type==="dxgw"?index.dxgws.get(a.resource)?.associations.some((x)=>x.to===t.id):index.vpns.get(a.resource)?.attach?.tgw===t.id,
          "TGW "+t.name+": attachment "+a.id+" names "+a.resource+", which is not a "+a.type+" for this TGW.");
        check(rts.has(a.routeTable),"TGW "+t.name+": attachment "+a.id+" is associated with exactly one route table of the TGW (R4).");
        for (const r of list(a.propagateTo??[],"attachment "+a.id+".propagateTo")) check(rts.has(r),"TGW "+t.name+": attachment "+a.id+" propagates to "+r+", not a route table of "+t.name+" (R4).");
        if (a.type==="vpc") for (const e of list(a.enis,"attachment "+a.id+".enis",1)) {
          const s=index.subnets.get(e.subnet);
          check(s&&s.vpc===a.resource&&inPrefix(parsePrefix(s.cidr),ipNumber(e.ip))&&!reserved(s,e.ip),"attachment "+a.id+": ENI "+e.ip+" must be a usable address of a subnet of "+a.resource+".");
        }
      }
      for (const r of t.routeTables) for (const x of list(r.static,"TGW route table "+r.id+".static")) {
        check(prefix(x.prefix),"TGW route table "+r.id+": "+x.prefix+" is not a prefix.");
        check(x.blackhole===true||atts.has(x.attachment),"TGW route table "+r.id+": "+x.attachment+" is not an attachment of "+t.name+" (R4).");
      }
    }
    for (const g of cfg.vgws) check(text(g.name,32)&&index.vpcs.has(g.vpc)&&integer(g.asn,1,4294967295),"VGW "+g.id+" needs a name, an ASN and a VPC.");

    // ---- DNS and mistakes ----
    for (const r of list(cfg.dns?.records,"dns.records")) check(idOk(r.id)&&text(r.name,253)&&ipv4(r.private)&&ipv4(r.public),"dns record "+r.id+": name, private and public answers.");
    const R=cfg.dns?.resolver;
    if (R) {
      check(index.sgs.has(R.securityGroup),"dns.resolver.securityGroup "+R.securityGroup+" does not exist.");
      for (const ip of list(R.inbound,"dns.resolver.inbound",1,6)) {
        const s=ipv4(ip)&&cfg.subnets.find((x)=>inPrefix(parsePrefix(x.cidr),ipNumber(ip)));
        check(s&&s.vpc===index.sgs.get(R.securityGroup).vpc,"Resolver inbound endpoint "+ip+" must be in a subnet of the security group's VPC.");
        check(!reserved(s,ip),"Resolver inbound endpoint "+ip+" is reserved in subnet "+s.id+" (R19).");
        const used=cfg.instances.find((i)=>i.ip===ip);
        check(!used,"Resolver inbound endpoint "+ip+" is used by "+used?.name+".");
      }
    }
    const M=cfg.mistakes??{}, mis=(k,ok)=>check(M[k]===undefined||ok(M[k]),"mistakes."+k+" names objects that do not exist.");
    mis("staticOverride",(m)=>index.tgwRts.has(m.routeTable)&&prefix(m.prefix)&&index.attachments.has(m.attachment));
    mis("specificOverVpn",(m)=>prefix(m.prefix)&&/^vpn:/.test(m.path)&&index.vpns.has(m.path.slice(4)));
    mis("noPropagation",(m)=>index.tgwRts.has(m.routeTable)&&Array.isArray(m.attachments)&&m.attachments.every((a)=>index.attachments.has(a)));
    mis("blackhole",(m)=>index.tgwRts.has(m.routeTable)&&prefix(m.prefix));
    mis("strictNacl",(m)=>index.nacls.has(m.nacl)&&Array.isArray(m.outbound)&&m.outbound.every(ruleOk));
    mis("dnsPublic",(m)=>m.forward==="internet");

    // ---- Lookups ----
    const lpm=(items,ip)=>{const n=ipNumber(ip);return n===null?undefined:items.filter((x)=>inPrefix(parsePrefix(x.cidr),n)).sort((a,b)=>parsePrefix(b.cidr).length-parsePrefix(a.cidr).length)[0];};
    index.subnetOf=(ip)=>lpm(cfg.subnets,ip);
    index.vpcOf=(ip)=>lpm(cfg.vpcs,ip);
    index.instanceByIp=(ip)=>cfg.instances.find((i)=>i.ip===ip);
    index.onpremHostByIp=(ip)=>O.hosts.find((h)=>h.ip===ip);
    index.hostById=(id)=>index.instances.get(id)??index.onpremHosts.get(id);
    index.tgwOf=new Map(cfg.tgws.flatMap((t)=>[...t.routeTables,...t.attachments].map((x)=>[x.id,t])));
    for (const f of Flavors.list()) f.validate?.(cfg,index);
    return index;
  }

  return {demo,validate,cidrText};
})();

if (typeof module!=="undefined") module.exports=AwsConfig;
