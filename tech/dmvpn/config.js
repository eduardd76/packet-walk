"use strict";
// DMVPN pack: sample network and validation. Cisco IOS XE 17.x routers (ISR / Catalyst 8000) on one mGRE overlay:
// one hub (NHS) and spokes, each with Tunnel0 (tunnel IP, ip mtu, adjust-mss, optional tunnel key) sourced from an
// NBMA interface in a front-door VRF, NHRP (network-id, NHS on the spokes, redirect on the hub, shortcut on the spokes),
// IKEv2/IPsec tunnel protection, EIGRP named mode over Tunnel0 and the LANs behind each router.
const DmvpnConfig = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix,ipString}=Core.net;

  const tun=(ip)=>({ip,mask:24,mtu:1400,mss:1360});
  const nbma=(ip)=>({interface:"GigabitEthernet0/1",ip,vrf:"INET",transport:"inet"});
  const nhs={ip:"10.0.0.1",nbma:"203.0.113.1"};
  const demo = {
    version:1, name:"ACME-DMVPN",
    transports:[{id:"inet",name:"Internet"}],
    routers:[
      {id:"hub1",name:"Hub-1",role:"hub",nbma:nbma("203.0.113.1"),tunnel:tun("10.0.0.1"),nhrp:{networkId:1,redirect:true}},
      {id:"spoke1",name:"Spoke-1",role:"spoke",nbma:nbma("198.51.100.11"),tunnel:tun("10.0.0.11"),nhrp:{networkId:1,nhs:{...nhs},shortcut:true}},
      {id:"spoke2",name:"Spoke-2",role:"spoke",nbma:nbma("192.0.2.12"),tunnel:tun("10.0.0.12"),nhrp:{networkId:1,nhs:{...nhs},shortcut:true}}],
    lans:[
      {id:"dc",router:"hub1",interface:"GigabitEthernet0/0",prefix:"10.10.10.0/24",gateway:"10.10.10.1"},
      {id:"lan1",router:"spoke1",interface:"GigabitEthernet0/0",prefix:"192.168.1.0/24",gateway:"192.168.1.1"},
      {id:"lan2",router:"spoke2",interface:"GigabitEthernet0/0",prefix:"192.168.2.0/24",gateway:"192.168.2.1"}],
    // IKEv2 proposal (encryption, PRF, DH group), the IPsec transform set and its mode, as in the profile DMVPN.
    crypto:{ikev2:{proposal:"aes-gcm-256",prf:"sha384",group:19},transform:"esp-gcm 256",mode:"transport"},
    // EIGRP named mode, af-interface Tunnel0 on the hub: summary-address, next-hop-self and split-horizon (both on by default).
    routing:{protocol:"EIGRP",as:100,summary:"192.168.0.0/16",nextHopSelf:true,splitHorizon:true},
    endpoints:[
      {id:"server1",name:"Server-1",ip:"10.10.10.10",lan:"dc"},
      {id:"pc1",name:"PC-1",ip:"192.168.1.10",lan:"lan1"},
      {id:"pc2",name:"PC-2",ip:"192.168.2.10",lan:"lan2"}]
  };
  const transforms=["esp-gcm 256","esp-gcm 128","esp-aes 256 esp-sha256-hmac","esp-aes 128 esp-sha256-hmac"];
  const groups=[14,15,16,19,20,21,24];

  function validate(cfg) {
    const check=(t,m)=>{if(!t)throw new Error(m);};
    const text=(v,max=80)=>typeof v==="string"&&v.trim().length>0&&v.length<=max;
    const integer=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
    const unique=(values,label)=>check(new Set(values).size===values.length,"Duplicate "+label+".");
    const ipv4=(v)=>ipNumber(v)!==null;
    check(cfg&&cfg.version===1&&text(cfg.name),"Use version 1 and a name.");
    const index={};
    for (const [key,[min,max]] of Object.entries({transports:[1,4],routers:[2,24],lans:[1,96],endpoints:[2,100]})) {
      const items=cfg[key];
      check(Array.isArray(items)&&items.length>=min&&items.length<=max,"Expected "+min+"–"+max+" entries in "+key+".");
      check(items.every((i)=>i&&typeof i.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(i.id)&&(key==="lans"||text(i.name))),"Each "+key+" entry needs an ID"+(key==="lans"?".":" and a name."));
      unique(items.map(({id})=>id),key+" ID");
      index[key]=new Map(items.map((i)=>[i.id,i]));
    }
    check(cfg.routers.every((r)=>r.role==="hub"||r.role==="spoke"),"Each router's role is hub or spoke.");
    const hubs=cfg.routers.filter((r)=>r.role==="hub");
    check(hubs.length===1,"Use exactly one hub (dual hub is not modelled).");
    const hub=index.hub=hubs[0];
    index.spokes=new Map(cfg.routers.filter((r)=>r.role==="spoke").map((r)=>[r.id,r]));
    for (const r of cfg.routers) {
      const n=r.nbma, t=r.tunnel, h=r.nhrp, w=r.name+": ";
      check(n&&text(n.interface)&&ipv4(n.ip)&&(n.vrf===undefined||text(n.vrf,32)),w+"nbma needs an interface and an IPv4 address (vrf is the front-door VRF, optional).");
      check(index.transports.has(n.transport),w+"nbma.transport must name an existing transport.");
      check(n.mtu===undefined||integer(n.mtu,576,9216),w+"nbma.mtu (the underlay MTU) is 576–9216.");
      check(t&&ipv4(t.ip)&&integer(t.mask,8,30),w+"tunnel needs an IPv4 address and a mask length 8–30.");
      check(integer(t.mtu,576,9976),w+"tunnel.mtu (ip mtu) is 576–9976.");
      check(integer(t.mss,500,1460),w+"tunnel.mss (ip tcp adjust-mss) is 500–1460.");
      check(t.mss<=t.mtu-40,w+"ip tcp adjust-mss "+t.mss+" is more than ip mtu "+t.mtu+" − 40 (IP and TCP headers) = "+(t.mtu-40)+".");
      check(t.key===undefined||integer(t.key,0,4294967295),w+"tunnel.key is a number 0–4294967295 (or leave it out).");
      check(h&&integer(h.networkId,1,4294967295),w+"nhrp.networkId is 1–4294967295.");
      check(h.auth===undefined||text(h.auth,8),w+"nhrp.auth is up to 8 characters.");
      if (r.role==="spoke") check(h.nhs&&h.nhs.ip===hub.tunnel.ip&&h.nhs.nbma===hub.nbma.ip,w+"the NHS must be the hub's tunnel address "+hub.tunnel.ip+" with NBMA "+hub.nbma.ip+".");
      else check(!h.nhs,w+"the hub is the NHS and has no nhs of its own.");
    }
    unique(cfg.routers.map((r)=>r.tunnel.ip),"tunnel address");
    unique(cfg.routers.map((r)=>r.nbma.ip),"NBMA address");
    check(cfg.routers.every((r)=>r.tunnel.mask===hub.tunnel.mask),"Every Tunnel0 uses the hub's mask /"+hub.tunnel.mask+".");
    const sub=parsePrefix(hub.tunnel.ip+"/"+hub.tunnel.mask), subText=ipString(sub.network)+"/"+sub.length;
    for (const r of cfg.routers) check(inPrefix(sub,ipNumber(r.tunnel.ip))&&ipNumber(r.tunnel.ip)!==sub.network,r.name+": tunnel address "+r.tunnel.ip+" must be a host in the overlay subnet "+subText+".");
    index.nbmaOf=new Map(cfg.routers.map((r)=>[r.tunnel.ip,r.nbma.ip]));
    const seen=[];
    for (const lan of cfg.lans) {
      check(index.routers.has(lan.router),"LAN "+lan.id+" needs an existing router.");
      const p=parsePrefix(lan.prefix);
      check(p&&p.network===p.ip,"LAN "+lan.id+": the prefix must look like 192.168.1.0/24.");
      check(text(lan.interface)&&ipv4(lan.gateway)&&inPrefix(p,ipNumber(lan.gateway)),"LAN "+lan.id+" needs an interface and a gateway inside "+lan.prefix+".");
      check(!inPrefix(sub,p.network)&&!inPrefix(p,sub.network),"LAN "+lan.id+" overlaps the overlay subnet "+subText+".");
      for (const o of seen) { const q=parsePrefix(o.prefix); check(!inPrefix(p,q.network)&&!inPrefix(q,p.network),"LAN "+lan.id+" and "+o.id+" overlap."); }
      seen.push(lan);
    }
    for (const ep of cfg.endpoints) {
      const lan=index.lans.get(ep.lan);
      check(lan,ep.name+" needs an existing lan.");
      check(ipv4(ep.ip)&&inPrefix(parsePrefix(lan.prefix),ipNumber(ep.ip))&&ep.ip!==lan.gateway,ep.name+": "+ep.ip+" must be a host inside "+lan.prefix+" (not the gateway).");
    }
    unique(cfg.endpoints.map(({ip})=>ip),"host address");
    const c=cfg.crypto;
    check(c&&c.ikev2&&text(c.ikev2.proposal,40)&&text(c.ikev2.prf,20)&&groups.includes(c.ikev2.group),"crypto.ikev2 needs a proposal, a prf and a DH group ("+groups.join(", ")+").");
    check(transforms.includes(c.transform),"crypto.transform is one of: "+transforms.join(", ")+".");
    check(c.mode==="transport"||c.mode==="tunnel","crypto.mode is transport or tunnel.");
    const g=cfg.routing;
    check(g&&g.protocol==="EIGRP"&&integer(g.as,1,65535),"routing is EIGRP (named mode) with an autonomous system 1–65535.");
    check(typeof g.nextHopSelf==="boolean"&&typeof g.splitHorizon==="boolean","routing.nextHopSelf and routing.splitHorizon are true or false.");
    if (g.summary!==undefined) { const s=parsePrefix(g.summary); check(s&&s.network===s.ip,"routing.summary must be a prefix like 192.168.0.0/16."); }
    return index;
  }

  return {demo,validate,transforms};
})();

if (typeof module!=="undefined") module.exports=DmvpnConfig;
