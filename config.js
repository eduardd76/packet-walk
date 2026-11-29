"use strict";

const TwinConfig = (() => {
  const links = [["l101","s201"],["l101","s202"],["l102","s201"],["l102","s202"]];
  const demo = {
    version:1, tenant:"MiniDC",
    leaves:[{id:"l101",name:"Leaf 101",tep:"192.0.2.101"},{id:"l102",name:"Leaf 102",tep:"192.0.2.102"}],
    spines:[{id:"s201",name:"Spine 201"},{id:"s202",name:"Spine 202"}],
    links,
    vrfs:[{id:"prod",name:"Prod",vnid:2600010,pcTag:49153,enforced:true,preferredGroup:true}],
    apps:[{id:"store",name:"Storefront"},{id:"orders",name:"Orders API"},{id:"reports",name:"Reporting"},{id:"billing",name:"Legacy Billing"}],
    bds:[
      {id:"web",name:"BD-Web",vrf:"prod",vnid:1600110,gateway:"198.51.100.1/24",unknownUnicast:"proxy",arpFlooding:false,gipo:"225.0.0.16"},
      {id:"api",name:"BD-API",vrf:"prod",vnid:1600120,gateway:"203.0.113.1/25",unknownUnicast:"proxy",arpFlooding:false,gipo:"225.0.0.32"},
      {id:"data",name:"BD-Reports",vrf:"prod",vnid:1600130,gateway:"203.0.113.129/25",unknownUnicast:"proxy",arpFlooding:false,gipo:"225.0.0.48"},
      {id:"legacy",name:"BD-Legacy",vrf:"prod",vnid:1600140,gateway:"198.18.10.1/24",unknownUnicast:"flood",arpFlooding:true,gipo:"225.0.0.64"}
    ],
    epgs:[
      {id:"web",name:"Web",app:"store",bd:"web",pcTag:16385,isolated:false},
      {id:"api",name:"API",app:"orders",bd:"api",pcTag:16386,isolated:false},
      {id:"reports",name:"Reports",app:"reports",bd:"data",pcTag:16387,isolated:false},
      {id:"web-admin",name:"Web-Admin",app:"store",bd:"web",pcTag:16388,isolated:false,preferredGroup:true},
      {id:"billing",name:"Billing",app:"billing",bd:"legacy",pcTag:16389,isolated:false,preferredGroup:true}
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
      {id:"bil03",name:"Billing-03",epg:"billing",leaf:"l101",ip:"198.18.10.42",mac:"0200.0000.0052",port:"Eth1/52",vlan:150}
    ],
    contracts:[
      {id:"web-orders",name:"Web-to-Orders",consumer:"web",provider:"api",protocol:"TCP",ports:[8443]},
      {id:"report-orders",name:"Reports-to-Orders",consumer:"reports",provider:"api",protocol:"TCP",ports:[5432],reverseFilterPorts:false},
      {id:"admin-web",name:"Admin-to-Web",consumer:"web-admin",provider:"web",protocol:"TCP",ports:[22]},
      {id:"web-internet",name:"Web-to-Internet",consumer:"web",provider:"internet",protocol:"TCP",ports:[443]},
      {id:"partner-web",name:"Partner-to-Web",consumer:"partner",provider:"web",protocol:"TCP",ports:[443]},
      {id:"any-metrics",name:"Any-to-Orders-Metrics",consumer:"any",provider:"api",protocol:"TCP",ports:[9100]}
    ],
    l3outs:[
      {id:"wan",name:"L3Out-WAN",vrf:"prod",leaf:"l102",port:"Eth1/48",vlan:2048,ip:"198.19.255.1/30",peer:"198.19.255.2",
        protocol:"BGP",routes:["0.0.0.0/0","198.19.20.0/24"]}
    ],
    externalEpgs:[
      {id:"internet",name:"Internet",l3out:"wan",pcTag:16390,subnets:["0.0.0.0/0"]},
      {id:"partner",name:"Partner",l3out:"wan",pcTag:16391,subnets:["198.19.20.0/24"]}
    ]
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
    const groups={leaves:[2,2],spines:[2,2],apps:[1,12],vrfs:[1,12],bds:[1,48],epgs:[1,60],endpoints:[2,100],contracts:[0,120]};
    const index={};
    for (const [key,[min,max]] of Object.entries(groups)) {
      const items=cfg[key];
      check(Array.isArray(items)&&items.length>=min&&items.length<=max,"Expected "+min+"–"+max+" entries in "+key+".");
      for (const item of items) check(item&&typeof item.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(item.id)&&text(item.name),
        "Each "+key+" entry needs an ID and name.");
      unique(items.map(({id})=>id),key+" ID");
      index[key]=new Map(items.map((item)=>[item.id,item]));
    }
    for (const [key,expected] of [["leaves",["l101","l102"]],["spines",["s201","s202"]]]) {
      check(expected.every((id)=>index[key].has(id)),key+" must use IDs "+expected.join(", ")+". You can rename the switches.");
    }
    check(cfg.leaves.every(({tep})=>ipNumber(tep)!==null),"Leaf TEPs must be IPv4 addresses.");
    unique(cfg.leaves.map(({tep})=>ipNumber(tep)),"leaf TEP");
    check(Array.isArray(cfg.links)&&cfg.links.length<=4&&cfg.links.every((p)=>Array.isArray(p)&&p.length===2&&index.leaves.has(p[0])&&index.spines.has(p[1])),
      "Each link must contain a leaf ID followed by a spine ID.");
    unique(cfg.links.map((link)=>link.join("/")),"fabric link");
    for (const vrf of cfg.vrfs) {
      check(vrf.pcTag===undefined||integer(vrf.pcTag,1,65535),"VRF "+vrf.id+" pcTag must be a number.");
      check(vrf.enforced===undefined||typeof vrf.enforced==="boolean","Set enforced on VRF "+vrf.id+" to true or false.");
      check(vrf.preferredGroup===undefined||typeof vrf.preferredGroup==="boolean","Set preferredGroup on VRF "+vrf.id+" to true or false.");
    }
    const vnids=[...cfg.vrfs,...cfg.bds].map(({vnid})=>vnid);
    check(vnids.every((v)=>integer(v,1,16777215)),"VNIDs must be integers between 1 and 16777215.");
    unique(vnids,"VNID");
    for (const bd of cfg.bds) {
      check(index.vrfs.has(bd.vrf),"Unknown VRF on "+bd.id+".");
      const gateway=parseGateway(bd.gateway);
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
      const a=parseGateway(bd.gateway);
      for (const peer of cfg.bds.slice(0,i).filter((item)=>item.vrf===bd.vrf)) {
        const b=parseGateway(peer.gateway), block=Math.max(a.size,b.size);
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
      const bd=index.bds.get(epg.bd), gateway=parseGateway(bd.gateway), ip=ipNumber(ep.ip);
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
    return index;
  }
  return {demo,validate,ipNumber,parsePrefix,inPrefix};
})();

if (typeof module!=="undefined") module.exports=TwinConfig;
