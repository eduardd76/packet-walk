"use strict";

const TwinConfig = (() => {
  const links = [["l101","s201"],["l101","s202"],["l102","s201"],["l102","s202"],["l103","s201"],["l103","s202"]];
  const demo = {
    version:1, tenant:"MiniDC",
    leaves:[{id:"l101",name:"Leaf 101",tep:"192.0.2.101"},{id:"l102",name:"Leaf 102",tep:"192.0.2.102"},
      // The border and service leaf: the L3Out and both firewalls attach here (role: "service" or absent).
      {id:"l103",name:"Leaf 103",tep:"192.0.2.103",role:"service"}],
    spines:[{id:"s201",name:"Spine 201"},{id:"s202",name:"Spine 202"}],
    links,
    vrfs:[{id:"prod",name:"Prod",vnid:2600010,pcTag:49153,enforced:true,preferredGroup:true},
      // Network-centric zones: L2-only BDs whose gateway is a firewall; the VRF is unenforced, as usual for this design.
      {id:"zones",name:"Zones",vnid:2600020,pcTag:49154,enforced:false}],
    apps:[{id:"store",name:"Storefront"},{id:"orders",name:"Orders API"},{id:"reports",name:"Reporting"},{id:"billing",name:"Legacy Billing"},{id:"campus",name:"Campus Zones"}],
    bds:[
      {id:"web",name:"BD-Web",vrf:"prod",vnid:1600110,gateway:"198.51.100.1/24",unknownUnicast:"proxy",arpFlooding:false,gipo:"225.0.0.16"},
      {id:"api",name:"BD-API",vrf:"prod",vnid:1600120,gateway:"203.0.113.1/25",unknownUnicast:"proxy",arpFlooding:false,gipo:"225.0.0.32"},
      {id:"data",name:"BD-Reports",vrf:"prod",vnid:1600130,gateway:"203.0.113.129/25",unknownUnicast:"proxy",arpFlooding:false,gipo:"225.0.0.48"},
      {id:"legacy",name:"BD-Legacy",vrf:"prod",vnid:1600140,gateway:"198.18.10.1/24",unknownUnicast:"flood",arpFlooding:true,gipo:"225.0.0.64"},
      // L2 only (unicast routing off): no gateway in ACI, the subnet's gateway is the firewall interface.
      {id:"zone-a",name:"BD-Zone-A",vrf:"zones",vnid:1600301,unicastRouting:false,unknownUnicast:"flood",arpFlooding:true,gipo:"225.0.1.1"},
      {id:"zone-b",name:"BD-Zone-B",vrf:"zones",vnid:1600302,unicastRouting:false,unknownUnicast:"flood",arpFlooding:true,gipo:"225.0.1.2"},
      // The load balancer's one-arm BD: the VIPs and the self IP live here.
      {id:"lb",name:"BD-LB",vrf:"prod",vnid:1600150,gateway:"10.9.0.1/24",unknownUnicast:"proxy",arpFlooding:false,gipo:"225.0.0.80"}
    ],
    epgs:[
      {id:"web",name:"Web",app:"store",bd:"web",pcTag:16385,isolated:false},
      {id:"api",name:"API",app:"orders",bd:"api",pcTag:16386,isolated:false},
      {id:"reports",name:"Reports",app:"reports",bd:"data",pcTag:16387,isolated:false},
      {id:"web-admin",name:"Web-Admin",app:"store",bd:"web",pcTag:16388,isolated:false,preferredGroup:true},
      {id:"billing",name:"Billing",app:"billing",bd:"legacy",pcTag:16389,isolated:false,preferredGroup:true},
      {id:"zone-a",name:"Zone-A",app:"campus",bd:"zone-a",pcTag:16401,isolated:false},
      {id:"zone-b",name:"Zone-B",app:"campus",bd:"zone-b",pcTag:16402,isolated:false},
      {id:"lb",name:"LB-OneArm",app:"store",bd:"lb",pcTag:16392,isolated:false}
    ],
    endpoints:[
      {id:"web01",name:"Web-01",epg:"web",leaf:"l101",ip:"198.51.100.10",mac:"0200.0000.0010",port:"Eth1/10",vlan:110},
      {id:"api01",name:"Orders-01",epg:"api",leaf:"l102",ip:"203.0.113.20",mac:"0200.0000.0020",port:"Eth1/20",vlan:120},
      {id:"rep01",name:"Reports-01",epg:"reports",leaf:"l101",ip:"203.0.113.150",mac:"0200.0000.0030",port:"Eth1/30",vlan:130},
      {id:"web02",name:"Web-02",epg:"web",leaf:"l102",ip:"198.51.100.11",mac:"0200.0000.0011",port:"Eth1/11",vlan:110},
      {id:"web03",name:"Web-03",epg:"web",leaf:"l101",ip:"198.51.100.12",mac:"0200.0000.0012",port:"Eth1/12",vlan:110},
      {id:"adm01",name:"Admin-01",epg:"web-admin",leaf:"l101",ip:"198.51.100.40",mac:"0200.0000.0040",port:"Eth1/40",vlan:140},
      {id:"bil01",name:"Billing-01",epg:"billing",leaf:"l101",ip:"198.18.10.40",mac:"0200.0000.0050",port:"Eth1/50",vlan:150},
      {id:"bil02",name:"Billing-02",epg:"billing",leaf:"l102",ip:"198.18.10.41",mac:"0200.0000.0051",port:"Eth1/51",vlan:150},
      {id:"bil03",name:"Billing-03",epg:"billing",leaf:"l101",ip:"198.18.10.42",mac:"0200.0000.0052",port:"Eth1/52",vlan:150},
      {id:"za1",name:"ZoneA-01",epg:"zone-a",leaf:"l101",ip:"10.30.1.11",mac:"0200.0000.0a11",port:"Eth1/60",vlan:301},
      {id:"za2",name:"ZoneA-02",epg:"zone-a",leaf:"l101",ip:"10.30.1.12",mac:"0200.0000.0a12",port:"Eth1/61",vlan:301},
      {id:"zb1",name:"ZoneB-01",epg:"zone-b",leaf:"l101",ip:"10.30.2.11",mac:"0200.0000.0b11",port:"Eth1/62",vlan:302},
      {id:"zb2",name:"ZoneB-02",epg:"zone-b",leaf:"l102",ip:"10.30.2.12",mac:"0200.0000.0b12",port:"Eth1/62",vlan:302}
    ],
    contracts:[
      {id:"web-orders",name:"Web-to-Orders",consumer:"web",provider:"api",protocol:"TCP",ports:[8443]},
      {id:"report-orders",name:"Reports-to-Orders",consumer:"reports",provider:"api",protocol:"TCP",ports:[5432],reverseFilterPorts:false},
      {id:"admin-web",name:"Admin-to-Web",consumer:"web-admin",provider:"web",protocol:"TCP",ports:[22]},
      {id:"web-internet",name:"Web-to-Internet",consumer:"web",provider:"internet",protocol:"TCP",ports:[443]},
      {id:"partner-web",name:"Partner-to-Web",consumer:"partner",provider:"web",protocol:"TCP",ports:[443]},
      {id:"any-metrics",name:"Any-to-Orders-Metrics",consumer:"any",provider:"api",protocol:"TCP",ports:[9100]},
      // One contract per leg of the load balancer: clients to the VIP, and the BIG-IP (self IP) to the pool members.
      {id:"reports-vip",name:"Reports-to-VIP",consumer:"reports",provider:"lb",protocol:"TCP",ports:[443,8443]},
      {id:"lb-web",name:"LB-to-Web",consumer:"lb",provider:"web",protocol:"TCP",ports:[443]}
    ],
    l3outs:[
      {id:"wan",name:"L3Out-WAN",vrf:"prod",leaf:"l103",port:"Eth1/48",vlan:2048,ip:"198.19.255.1/30",peer:"198.19.255.2",
        protocol:"BGP",routes:["0.0.0.0/0","198.19.20.0/24"]}
    ],
    externalEpgs:[
      {id:"internet",name:"Internet",l3out:"wan",pcTag:16390,subnets:["0.0.0.0/0"]},
      {id:"partner",name:"Partner",l3out:"wan",pcTag:16391,subnets:["198.19.20.0/24"]}
    ],
    // Stateful firewalls. Rules: first match by seq, then the implicit interzone deny. mac: the physical port's MAC,
    // shared by its sub-interfaces. An interface is a zone gateway (epg/vlan on a leaf port), the L3Out peer, or
    // outside the fabric (pat: interface PAT for traffic leaving through it).
    firewalls:[
      {id:"fw-int",name:"FW-Int",mac:"0050.56aa.0001",
        interfaces:[
          {id:"in-a",zone:"zone-a",epg:"zone-a",leaf:"l103",port:"Eth1/30",vlan:301,ip:"10.30.1.1/24"},
          {id:"in-b",zone:"zone-b",epg:"zone-b",leaf:"l103",port:"Eth1/30",vlan:302,ip:"10.30.2.1/24"}],
        rules:[
          {seq:10,name:"a-to-b-https",from:"zone-a",to:"zone-b",src:"10.30.1.0/24",dst:"10.30.2.0/24",protocol:"TCP",ports:[443],action:"permit"},
          {seq:20,name:"a-to-b-rest",from:"zone-a",to:"zone-b",src:"any",dst:"any",protocol:"any",action:"deny"}]},
      {id:"fw-edge",name:"FW-Edge",mac:"0050.56aa.0002",
        interfaces:[
          {id:"inside",zone:"inside",l3out:"wan",ip:"198.19.255.2/30"},
          {id:"outside",zone:"outside",ip:"198.19.200.2/29",pat:true}],
        rules:[
          {seq:5,name:"block-bad-range",from:"inside",to:"outside",src:"any",dst:"198.19.66.0/24",protocol:"any",action:"deny"},
          {seq:10,name:"web-to-internet",from:"inside",to:"outside",src:"198.51.100.0/24",dst:"any",protocol:"TCP",ports:[443],action:"permit"},
          {seq:20,name:"partner-to-web",from:"outside",to:"inside",src:"198.19.20.0/24",dst:"198.51.100.0/24",protocol:"TCP",ports:[443],action:"permit"},
          {seq:30,name:"partner-to-orders",from:"outside",to:"inside",src:"198.19.20.0/24",dst:"203.0.113.0/24",protocol:"TCP",ports:[8443],action:"permit"}]}
    ],
    // Load balancers: a BIG-IP attached one-arm to the service leaf (an EPG static path), its virtual servers and pools.
    adcs:[{id:"f5",name:"BIG-IP-01",dialect:"tmsh",mac:"0094.a1f5.0001",leaf:"l103",port:"Eth1/31",vlan:400,epg:"lb",selfIp:"10.9.0.5/24",gateway:"10.9.0.1"}],
    virtualServers:[
      {id:"vs-web",name:"vs_web_443",adc:"f5",vip:"10.9.0.100",port:443,protocol:"TCP",pool:"web-pool",snat:"automap"},
      {id:"vs-web-nosnat",name:"vs_web_8443",adc:"f5",vip:"10.9.0.100",port:8443,protocol:"TCP",pool:"web-pool",snat:"none"}],
    pools:[{id:"web-pool",name:"pool_web",method:"round-robin",monitor:"https",members:[{endpoint:"web02",port:443},{endpoint:"web01",port:443}]}]
  };
  const integer=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
  function ipNumber(value) {
    if (typeof value!=="string"||!/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return null;
    const parts=value.split(".").map(Number);
    return parts.every((p)=>p<=255)?parts.reduce((a,b)=>a*256+b,0):null;
  }
  function parseGateway(value) {
    if (typeof value!=="string") return null;
    const match=/^(.+)\/(\d{1,2})$/.exec(value);
    if (!match) return null;
    const ip=ipNumber(match[1]), prefix=Number(match[2]);
    if (ip===null||!integer(prefix,1,30)) return null;
    return {ip,size:2**(32-prefix),address:match[1]};
  }
  // A route or classification prefix: network address plus length, /0 allowed (0.0.0.0/0 is the usual "everything").
  function parsePrefix(value) {
    if (typeof value!=="string") return null;
    const match=/^(.+)\/(\d{1,2})$/.exec(value);
    if (!match) return null;
    const ip=ipNumber(match[1]), length=Number(match[2]);
    if (ip===null||!integer(length,0,32)) return null;
    const size=2**(32-length);
    return ip%size===0?{ip,length,size}:null;
  }
  const inPrefix=(ip,prefix)=>Math.floor(ip/prefix.size)===Math.floor(prefix.ip/prefix.size);
  function validate(cfg) {
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const text=(v)=>typeof v==="string"&&v.trim().length>0&&v.length<=80;
    const unique=(values,label)=>check(new Set(values).size===values.length,"Duplicate "+label+".");
    check(cfg && cfg.version===1 && text(cfg.tenant),"Use version 1 and a tenant name.");
    const groups={leaves:[1,24],spines:[1,8],apps:[1,12],vrfs:[1,12],bds:[1,48],epgs:[1,60],endpoints:[2,100],contracts:[0,120]};
    const index={};
    for (const [key,[min,max]] of Object.entries(groups)) {
      const items=cfg[key];
      check(Array.isArray(items)&&items.length>=min&&items.length<=max,"Expected "+min+"–"+max+" entries in "+key+(Array.isArray(items)?" (found "+items.length+").":"."));
      for (const item of items) check(item&&typeof item.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(item.id)&&text(item.name),
        "Each "+key+" entry needs an ID and name.");
      unique(items.map(({id})=>id),key+" ID");
      index[key]=new Map(items.map((item)=>[item.id,item]));
    }
    check(cfg.leaves.every(({tep})=>ipNumber(tep)!==null),"Leaf TEPs must be IPv4 addresses.");
    unique(cfg.leaves.map(({tep})=>ipNumber(tep)),"leaf TEP");
    for (const leaf of cfg.leaves) check(leaf.role===undefined||leaf.role==="service",leaf.id+": role must be \"service\" or left out.");
    check(Array.isArray(cfg.links)&&cfg.links.length<=cfg.leaves.length*cfg.spines.length&&cfg.links.every((p)=>Array.isArray(p)&&p.length===2&&index.leaves.has(p[0])&&index.spines.has(p[1])),
      "Each link must contain a leaf ID followed by a spine ID.");
    unique(cfg.links.map((link)=>link.join("/")),"fabric link");
    for (const vrf of cfg.vrfs) {
      check(vrf.pcTag===undefined||integer(vrf.pcTag,1,65535),"VRF "+vrf.id+" pcTag must be a number.");
      check(vrf.enforced===undefined||typeof vrf.enforced==="boolean","Set enforced on VRF "+vrf.id+" to true or false.");
      check(vrf.preferredGroup===undefined||typeof vrf.preferredGroup==="boolean","Set preferredGroup on VRF "+vrf.id+" to true or false.");
    }
    // Firewalls first: an L2-only BD's subnet is the firewall interface that is its gateway.
    const firewalls=cfg.firewalls??[];
    check(Array.isArray(firewalls)&&firewalls.length<=4,"Use up to 4 firewalls.");
    const fwGatewayOf=new Map();
    for (const fw of firewalls) {
      check(fw&&typeof fw.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(fw.id)&&text(fw.name),"Each firewall needs an ID and name.");
      check(Array.isArray(fw.interfaces)&&fw.interfaces.length>=1&&fw.interfaces.length<=16,"Firewall "+fw.id+" needs 1–16 interfaces.");
      for (const iface of fw.interfaces) if (iface?.epg!==undefined) {
        const epg=index.epgs.get(iface.epg);
        check(epg,"Firewall "+fw.id+" interface "+iface.id+" uses an unknown EPG.");
        check(index.bds.get(epg.bd)?.unicastRouting===false,
          "Firewall "+fw.id+" interface "+iface.id+" is a gateway, so its EPG must be in an L2-only BD (unicast routing off).");
        fwGatewayOf.set(epg.bd,{fw,iface});
      }
    }
    const routed=(bd)=>bd.unicastRouting!==false;
    const subnetOf=(bd)=>parseGateway(routed(bd)?bd.gateway:fwGatewayOf.get(bd.id)?.iface.ip);
    const vnids=[...cfg.vrfs,...cfg.bds].map(({vnid})=>vnid);
    check(vnids.every((v)=>integer(v,1,16777215)),"VNIDs must be integers between 1 and 16777215.");
    unique(vnids,"VNID");
    for (const bd of cfg.bds) {
      check(index.vrfs.has(bd.vrf),"Unknown VRF on "+bd.id+".");
      check(bd.unicastRouting===undefined||typeof bd.unicastRouting==="boolean","Set unicastRouting on "+bd.id+" to true or false.");
      if (!routed(bd)) {
        check(bd.gateway===undefined,bd.id+" has unicast routing off, so it has no gateway in ACI: the firewall interface is the gateway.");
        check(bd.arpFlooding===true,bd.id+" is L2 only: ACI learns no IPs there, so ARP flooding must be on.");
        check(fwGatewayOf.has(bd.id),bd.id+" is L2 only and needs a firewall gateway interface in one of its EPGs.");
      }
      const gateway=subnetOf(bd);
      check(gateway && gateway.ip%gateway.size>0 && gateway.ip%gateway.size<gateway.size-1,
        "Use a host IPv4 gateway with prefix (for example 198.51.100.1/24) on "+bd.id+".");
      // Optional flooding settings. Omitted means the APIC defaults: hardware proxy, no ARP flooding.
      check(bd.unknownUnicast===undefined||["proxy","flood"].includes(bd.unknownUnicast),
        "Set unknownUnicast on "+bd.id+" to \"proxy\" or \"flood\".");
      check(bd.arpFlooding===undefined||typeof bd.arpFlooding==="boolean","Set arpFlooding on "+bd.id+" to true or false.");
      check(bd.unknownUnicast!=="flood"||bd.arpFlooding===true,
        "APIC turns ARP flooding on when L2 unknown unicast is Flood. Set arpFlooding to true on "+bd.id+".");
      const group=bd.gipo===undefined?null:ipNumber(bd.gipo);
      check(bd.gipo===undefined||(group!==null&&group>=0xE0000000&&group<=0xEFFFFFFF),
        "Use an IPv4 multicast address (224.0.0.0–239.255.255.255) for gipo on "+bd.id+".");
    }
    unique(cfg.bds.filter((bd)=>bd.gipo!==undefined).map((bd)=>bd.gipo),"BD GIPo");
    for (const [i,bd] of cfg.bds.entries()) {
      const a=subnetOf(bd);
      for (const peer of cfg.bds.slice(0,i).filter((item)=>item.vrf===bd.vrf)) {
        const b=subnetOf(peer), block=Math.max(a.size,b.size);
        check(Math.floor(a.ip/block)!==Math.floor(b.ip/block),"Overlapping BD subnets in VRF "+bd.vrf+".");
      }
    }
    for (const epg of cfg.epgs) {
      check(index.apps.has(epg.app)&&index.bds.has(epg.bd),"Unknown app or BD on EPG "+epg.id+".");
      check(integer(epg.pcTag,1,65535)&&typeof epg.isolated==="boolean","EPG "+epg.id+" needs a numeric pcTag and boolean isolated.");
      check(epg.preferredGroup===undefined||typeof epg.preferredGroup==="boolean","Set preferredGroup on EPG "+epg.id+" to true or false.");
      check(!epg.preferredGroup||index.vrfs.get(index.bds.get(epg.bd).vrf).preferredGroup===true,
        "EPG "+epg.id+" is a preferred-group member, so enable preferredGroup on its VRF.");
    }
    const addresses=[], macs=[], attachments=new Map();
    for (const ep of cfg.endpoints) {
      const epg=index.epgs.get(ep.epg);
      check(epg && index.leaves.has(ep.leaf),"Unknown EPG or leaf on "+ep.id+".");
      const bd=index.bds.get(epg.bd), gateway=subnetOf(bd), ip=ipNumber(ep.ip);
      check(ip!==null&&Math.floor(ip/gateway.size)===Math.floor(gateway.ip/gateway.size)&&ip!==gateway.ip&&ip%gateway.size>0&&ip%gateway.size<gateway.size-1,
        "Endpoint "+ep.id+" needs an unused host IP inside "+bd.name+".");
      check(typeof ep.mac==="string"&&/^[0-9a-f]{4}(\.[0-9a-f]{4}){2}$/i.test(ep.mac),"Use xxxx.xxxx.xxxx MAC format on "+ep.id+".");
      check(text(ep.port)&&integer(ep.vlan,1,4094),"Endpoint "+ep.id+" requires a port and VLAN 1–4094.");
      const attachment=ep.leaf+"/"+ep.port.toLowerCase()+"/"+ep.vlan;
      check(!attachments.has(attachment)||attachments.get(attachment)===ep.epg,"Conflicting EPGs on "+attachment+".");
      attachments.set(attachment,ep.epg);
      addresses.push(bd.vrf+"/"+ip);
      macs.push(bd.id+"/"+ep.mac.toLowerCase());
    }
    unique(addresses,"endpoint IP in a VRF"); unique(macs,"MAC in a BD");
    // Optional L3Outs on a border leaf, and the external EPGs that classify outside addresses by longest prefix.
    const l3outs=cfg.l3outs??[], externalEpgs=cfg.externalEpgs??[];
    check(Array.isArray(l3outs)&&l3outs.length<=4&&Array.isArray(externalEpgs)&&externalEpgs.length<=24,
      "Use up to 4 l3outs and 24 externalEpgs.");
    for (const [key,items] of [["l3outs",l3outs],["externalEpgs",externalEpgs]]) {
      for (const item of items) check(item&&typeof item.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(item.id)&&text(item.name),
        "Each "+key+" entry needs an ID and name.");
      unique(items.map(({id})=>id),key+" ID");
      index[key]=new Map(items.map((item)=>[item.id,item]));
    }
    for (const out of l3outs) {
      check(index.vrfs.has(out.vrf)&&index.leaves.has(out.leaf),"Unknown VRF or border leaf on L3Out "+out.id+".");
      check(text(out.port)&&(out.vlan===undefined||integer(out.vlan,1,4094)),"L3Out "+out.id+" needs an interface and, for a sub-interface, a VLAN 1–4094.");
      const local=parseGateway(out.ip), peer=ipNumber(out.peer);
      check(local&&peer!==null&&peer!==local.ip&&Math.floor(peer/local.size)===Math.floor(local.ip/local.size),
        "L3Out "+out.id+" needs an interface IP with prefix and a peer address in the same subnet.");
      check(["BGP","OSPF","EIGRP","Static"].includes(out.protocol),"Set protocol on L3Out "+out.id+" to BGP, OSPF, EIGRP, or Static.");
      check(Array.isArray(out.routes)&&out.routes.length>0&&out.routes.every((r)=>parsePrefix(r)),
        "L3Out "+out.id+" needs learned routes as network/length prefixes, for example 0.0.0.0/0.");
      // Optional: BDs whose subnets this L3Out advertises to its peer (BD subnet "advertised externally" + L3Out association).
      check(out.advertise===undefined||Array.isArray(out.advertise)&&out.advertise.length>0&&new Set(out.advertise).size===out.advertise.length&&
        out.advertise.every((id)=>{const bd=index.bds.get(id);return bd&&bd.vrf===out.vrf&&bd.unicastRouting!==false&&parseGateway(bd.gateway);}),
        "L3Out "+out.id+": advertise lists routed BDs (with a gateway) in its VRF, once each.");
      if (out.vlan!==undefined) {
        const attachment=out.leaf+"/"+out.port.toLowerCase()+"/"+out.vlan;
        check(!attachments.has(attachment),"L3Out "+out.id+" uses an interface and VLAN that an endpoint already uses.");
      }
    }
    const classified=[];
    for (const ext of externalEpgs) {
      const out=index.l3outs.get(ext.l3out);
      check(out,"Unknown L3Out on external EPG "+ext.id+".");
      check(!index.epgs.has(ext.id),"External EPG "+ext.id+" reuses an EPG ID.");
      check(integer(ext.pcTag,1,65535),"External EPG "+ext.id+" needs a numeric pcTag.");
      check(Array.isArray(ext.subnets)&&ext.subnets.length>0&&ext.subnets.every((s)=>parsePrefix(s)),
        "External EPG "+ext.id+" needs subnets as network/length prefixes, for example 203.0.113.0/24.");
      for (const subnet of ext.subnets) classified.push(out.vrf+"/"+subnet);
    }
    unique(classified,"external EPG subnet in a VRF");
    unique([...cfg.epgs.map((e)=>index.bds.get(e.bd).vrf+"/"+e.pcTag),
      ...externalEpgs.map((e)=>index.l3outs.get(e.l3out).vrf+"/"+e.pcTag)],"pcTag in a VRF");
    // "any" is the VRF's vzAny: every EPG and external EPG in the VRF of the other side.
    const isGroup=(id)=>id==="any"||index.epgs.has(id)||index.externalEpgs.has(id);
    for (const rule of cfg.contracts) {
      check(isGroup(rule.consumer)&&isGroup(rule.provider)&&rule.consumer!==rule.provider,"Invalid consumer/provider on "+rule.id+".");
      check(["TCP","UDP"].includes(rule.protocol)&&Array.isArray(rule.ports)&&rule.ports.length>0&&rule.ports.every((p)=>integer(p,1,65535)),
        "Choose TCP or UDP and destination ports on "+rule.id+".");
      check(rule.applyBothDirections===undefined||typeof rule.applyBothDirections==="boolean",
        "Set applyBothDirections on "+rule.id+" to true or false.");
      check(rule.reverseFilterPorts===undefined||typeof rule.reverseFilterPorts==="boolean",
        "Set reverseFilterPorts on "+rule.id+" to true or false.");
    }
    // Firewalls: interfaces (zone gateway on a leaf port, the L3Out peer, or outside the fabric) and stateful rules.
    index.firewalls=new Map(firewalls.map((fw)=>[fw.id,fw]));
    index.fwIfOf=new Map();
    unique(firewalls.map(({id})=>id),"firewall ID");
    const isMac=(v)=>typeof v==="string"&&/^[0-9a-f]{4}(\.[0-9a-f]{4}){2}$/i.test(v);
    for (const fw of firewalls) {
      check(isMac(fw.mac),"Use xxxx.xxxx.xxxx MAC format on firewall "+fw.id+".");
      unique(fw.interfaces.map((i)=>i?.id),"interface ID on "+fw.id);
      const zones=new Set();
      for (const iface of fw.interfaces) {
        const where=fw.id+" interface "+iface?.id;
        check(iface&&typeof iface.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(iface.id)&&typeof iface.zone==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(iface.zone),
          "Firewall "+fw.id+": each interface needs an ID and a zone.");
        zones.add(iface.zone);
        const ip=parseGateway(iface.ip);
        check(ip&&ip.ip%ip.size>0&&ip.ip%ip.size<ip.size-1,"Firewall "+where+" needs a host IP with prefix, for example 10.30.1.1/24.");
        if (iface.epg!==undefined) {
          const epg=index.epgs.get(iface.epg), bd=index.bds.get(epg.bd);
          check(!routed(bd),"Firewall "+where+" is a gateway, so its EPG must be in an L2-only BD (unicast routing off).");
          check(index.leaves.has(iface.leaf)&&text(iface.port)&&integer(iface.vlan,1,4094),"Firewall "+where+" needs a leaf, a port and a VLAN 1–4094.");
          const attachment=iface.leaf+"/"+iface.port.toLowerCase()+"/"+iface.vlan;
          check(!attachments.has(attachment)||attachments.get(attachment)===iface.epg,"Conflicting EPGs on "+attachment+".");
          attachments.set(attachment,iface.epg);
          addresses.push(bd.vrf+"/"+ip.ip);
          index.fwIfOf.set(iface.epg,{fw,iface});
        } else if (iface.l3out!==undefined) {
          const out=index.l3outs.get(iface.l3out);
          check(out,"Firewall "+where+" uses an unknown L3Out.");
          check(ipNumber(out.peer)===ip.ip,"Firewall "+where+" must use the L3Out "+out.id+" peer address "+out.peer+".");
        }
        check(iface.pat===undefined||typeof iface.pat==="boolean","Set pat on firewall "+where+" to true or false.");
      }
      check(!fw.interfaces.some((i)=>i?.l3out)||fw.interfaces.some((i)=>i&&!i.epg&&!i.l3out),
        "Firewall "+fw.id+" is an L3Out peer, so it needs an outside interface (no epg, no l3out) toward the outside networks.");
      check(Array.isArray(fw.rules)&&fw.rules.length<=64,"Firewall "+fw.id+" needs a rules list (up to 64).");
      unique(fw.rules.map((r)=>r?.seq),"rule seq on "+fw.id);
      const prefix=(v)=>v==="any"||Boolean(parsePrefix(v));
      for (const r of fw.rules) {
        const where="Firewall "+fw.id+" rule "+r?.seq;
        check(r&&integer(r.seq,1,65535)&&text(r.name),where+" needs a seq 1–65535 and a name.");
        check(["permit","deny"].includes(r.action),where+": action is permit or deny.");
        check(prefix(r.src)&&prefix(r.dst),where+": src and dst are \"any\" or a prefix such as 10.30.1.0/24.");
        check(["TCP","UDP","ICMP","any"].includes(r.protocol),where+": protocol is TCP, UDP, ICMP or any.");
        check(r.ports===undefined||Array.isArray(r.ports)&&r.ports.length>0&&r.ports.every((p)=>integer(p,1,65535)),where+": ports are 1–65535.");
        check([r.from,r.to].every((z)=>z===undefined||z==="any"||zones.has(z)),where+" names a zone that is not on this firewall.");
      }
    }
    // Load balancers (one-arm): attached to a leaf port in an EPG of a routed BD; virtual servers (VIPs) and pools.
    const adcs=cfg.adcs??[], vss=cfg.virtualServers??[], pools=cfg.pools??[];
    check([adcs,vss,pools].every(Array.isArray)&&adcs.length<=4&&vss.length<=16&&pools.length<=16,"Use up to 4 adcs, 16 virtualServers and 16 pools.");
    for (const [key,items] of [["adcs",adcs],["virtualServers",vss],["pools",pools]]) {
      for (const item of items) check(item&&typeof item.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(item.id)&&text(item.name),"Each "+key+" entry needs an ID and name.");
      unique(items.map(({id})=>id),key+" ID");
      index[key]=new Map(items.map((item)=>[item.id,item]));
    }
    const hostIn=(value,bd)=>{
      const g=subnetOf(bd), ip=ipNumber(value);
      return ip!==null&&Math.floor(ip/g.size)===Math.floor(g.ip/g.size)&&ip!==g.ip&&ip%g.size>0&&ip%g.size<g.size-1;
    };
    const bdOfAdc=(a)=>index.bds.get(index.epgs.get(a.epg).bd);
    for (const a of adcs) {
      const epg=index.epgs.get(a.epg);
      check(epg,"ADC "+a.id+" uses an unknown EPG.");
      const bd=bdOfAdc(a);
      check(routed(bd),"ADC "+a.id+": one-arm needs its EPG in a routed BD, whose gateway routes the traffic.");
      check(isMac(a.mac),"Use xxxx.xxxx.xxxx MAC format on ADC "+a.id+".");
      check(a.dialect===undefined||a.dialect==="tmsh","ADC "+a.id+": dialect is tmsh.");
      check(index.leaves.has(a.leaf)&&text(a.port)&&integer(a.vlan,1,4094),"ADC "+a.id+" needs a leaf, a port and a VLAN 1–4094.");
      const self=parseGateway(a.selfIp);
      check(self&&hostIn(String(a.selfIp).split("/")[0],bd),"ADC "+a.id+": the self IP must be a host address with prefix inside "+bd.name+".");
      check(a.gateway===undefined||ipNumber(a.gateway)===subnetOf(bd).ip,"ADC "+a.id+": its default gateway is "+bd.name+"'s gateway.");
      check(!macs.includes(bd.id+"/"+a.mac.toLowerCase()),"ADC "+a.id+": an endpoint in "+bd.name+" already uses its MAC "+a.mac+".");
      const attachment=a.leaf+"/"+a.port.toLowerCase()+"/"+a.vlan;
      check(!attachments.has(attachment)||attachments.get(attachment)===a.epg,"Conflicting EPGs on "+attachment+".");
      attachments.set(attachment,a.epg);
      addresses.push(bd.vrf+"/"+self.ip);
    }
    for (const p of pools) {
      check((p.method??"round-robin")==="round-robin","Pool "+p.id+": method is round-robin.");
      check(Array.isArray(p.members)&&p.members.length>=1&&p.members.length<=16,"Pool "+p.id+" needs 1–16 members.");
      for (const m of p.members) check(m&&index.endpoints.has(m.endpoint)&&integer(m.port,1,65535),
        "Pool "+p.id+": each member is an endpoint ID and a port 1–65535.");
    }
    const vips=new Set();
    for (const v of vss) {
      const a=index.adcs.get(v.adc), p=index.pools.get(v.pool);
      check(a&&p,"Virtual server "+v.id+" needs a known adc and pool.");
      const bd=bdOfAdc(a);
      check(hostIn(v.vip,bd),"Virtual server "+v.id+": the VIP must be a host address inside "+bd.name+".");
      check(integer(v.port,1,65535)&&["TCP","UDP"].includes(v.protocol),"Virtual server "+v.id+" needs a port 1–65535 and TCP or UDP.");
      check(["automap","none"].includes(v.snat),"Virtual server "+v.id+": snat is automap or none.");
      for (const m of p.members) check(index.bds.get(index.epgs.get(index.endpoints.get(m.endpoint).epg).bd).vrf===bd.vrf,
        "Virtual server "+v.id+": pool member "+m.endpoint+" is not in the BIG-IP's VRF.");
      vips.add(bd.vrf+"/"+ipNumber(v.vip));
    }
    unique([...addresses,...vips],"address in a VRF (endpoint, firewall, self IP or VIP)");
    unique(vss.map((v)=>v.vip+":"+v.protocol+"/"+v.port),"virtual server address and port");
    return index;
  }
  return {demo,validate,ipNumber,parsePrefix,inPrefix};
})();

if (typeof module!=="undefined") module.exports=TwinConfig;
