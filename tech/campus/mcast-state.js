"use strict";
// Campus Multicast state (pure, no step text): what show ip mroute would hold in the lab for one state of the network.
//   state(cfg, index, flow) → {rpOf(router, group), rpf(router, address), igmp(receiverId, group), tree(group, source),
//     joinPath(router, group, source?), net, pimOn(linkId), mroutes}
// - RP(G): the static RP whose group range covers G (ip pim rp-address <rp> <acl> on every router); none for an ASM group
//   outside every range; SSM for the SSM range (ip pim ssm default, 232/8). flow.wrongRp names a router whose mapping
//   points at mcast.mistakenRp instead.
// - RPF(address) at a router: a static mroute covering it first (only with flow.mroute; AD 0 beats the unicast route),
//   else Routing's unicast RIB, longest match (CampusRouting.lib.compute: the same RIB the Routing flavor walks). ECMP:
//   the highest PIM neighbour address among the equal-cost next hops. An RPF interface without PIM (flow.pimOff = a
//   link ID, or unavailableSpine "pim:<link>") leaves no RPF neighbour: no join goes upstream.
// - tree(G, S): the steady state after the receivers' joins. ASM: each last-hop router (LHR) joins (*,G) toward the RP
//   hop by hop; an upstream router whose own RP for G differs drops the join (%PIM-6-INVALID_RP_JOIN). With
//   spt-threshold 0 (the IOS XE default) every LHR whose shared tree delivered then joins (S,G) toward the source and,
//   when its RPF neighbour for S differs from the one for the RP, prunes (S,G,rpt) toward the RP. The RP joins (S,G)
//   while its shared-tree OIL for S is not empty, else its (S,G) keeps a null OIL (flag P) and it is pruned off the
//   source tree. flow.sptInfinity: LHRs stay on (*,G); only the RP joins the source. SSM: (S,G) joins only, no RP.
//   One OIL entry per interface (never per receiver); the data walk replicates along these OILs.
const CampusMcast = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Routing = typeof CampusRouting!=="undefined" ? CampusRouting : require("./routing.js");
  const {ipNumber,parsePrefix,inPrefix}=Core.net;
  const covers=(prefix,ip)=>inPrefix(parsePrefix(prefix),ipNumber(ip));
  const lenOf=(prefix)=>parsePrefix(prefix).length;
  // 01:00:5e + the low 23 bits of the group, in the lab's dotted form (239.1.1.1 → 0100.5e01.0101).
  const groupMac=(g)=>{const h=(ipNumber(g)&0x7fffff).toString(16).padStart(6,"0");return "0100.5e"+h.slice(0,2)+"."+h.slice(2);};

  function state(cfg,index,flow={}) {
    const I=index.routing, M=index.mcast;
    if (!I||!M) throw new Error("This lab has no multicast part (mcast, with the routing and switching parts).");
    const us=typeof flow.unavailableSpine==="string"?flow.unavailableSpine:undefined;
    const pimOff=flow.pimOff??(us?.startsWith("pim:")?us.slice(4):null), wrongRp=flow.wrongRp??(us?.startsWith("rp:")?us.slice(3):null);
    const down=us&&!/^(pim|rp):/.test(us)?us:undefined;
    const net=Routing.lib.compute(cfg,I,{down});
    const R=(id)=>I.R.get(id);
    const pimOn=(link)=>link!==pimOff;
    const linkUp=(l)=>l.id!==net.downLink?.id&&net.up(l.a)&&net.up(l.b);
    const ownerRouter=(ip)=>{const o=I.owner.get(ip);return o?.kind==="router"?o.id:null;};
    const side=(l,X)=>l.a===X?{iface:l.aIf,ip:l.aIp,nb:l.b,nbIf:l.bIf,nbIp:l.bIp}:{iface:l.bIf,ip:l.bIp,nb:l.a,nbIf:l.aIf,nbIp:l.aIp};

    const rpOf=(X,G)=>{
      if (covers(M.ssm,G)) return {ssm:true};
      const rp=M.rps.filter((r)=>covers(r.groups,G)).sort((a,b)=>lenOf(b.groups)-lenOf(a.groups))[0];
      if (!rp) return null;
      const address=wrongRp===X&&M.mistakenRp?M.mistakenRp:rp.address;
      return {...rp,address,router:ownerRouter(address),wrong:address!==rp.address};
    };

    function rpf(X,addr) {
      if (!net.up(X)) return null;
      if (ownerRouter(addr)===X) return {self:true,connected:true,iface:"Loopback0",neighbor:null,via:"unicast",pim:true,route:null,ecmp:null};
      const viaLink=(l,extra)=>{const s=side(l,X), pim=pimOn(l.id);
        return {iface:s.iface,neighbor:pim?s.nbIp:null,nbrRouter:s.nb,nbrIface:s.nbIf,ownIp:s.ip,hopIp:s.nbIp,link:l.id,pim,ecmp:null,...extra};};
      if (flow.mroute) {
        const m=M.mroutes.filter((x)=>x.router===X&&covers(x.prefix,addr)).sort((a,b)=>lenOf(b.prefix)-lenOf(a.prefix))[0];
        const l=m&&[...I.links.values()].find((k)=>linkUp(k)&&(k.a===X||k.b===X)&&side(k,X).nbIp===m.nextHop);
        if (l) return viaLink(l,{via:"mroute",route:m});
      }
      const route=net.lpm(net.ribs.get(X).best,addr);
      if (!route) return {none:true,iface:null,neighbor:null,via:"unicast",pim:false,route:null,ecmp:null};
      if (route.proto==="connected") return {connected:true,iface:route.iface,neighbor:null,via:"unicast",pim:true,route,ecmp:null};
      const hops=(net.direct(X,route)??[]).filter((h)=>h.link);
      if (!hops.length) return {none:true,iface:null,neighbor:null,via:"unicast",pim:false,route,ecmp:null};
      const ecmp=hops.length>1?[...hops].sort((a,b)=>ipNumber(a.ip)-ipNumber(b.ip)):null;
      const withPim=hops.filter((h)=>pimOn(h.link)).sort((a,b)=>ipNumber(b.ip)-ipNumber(a.ip));
      const pick=withPim[0]??hops[0];
      return viaLink(I.links.get(pick.link),{via:"unicast",route,ecmp});
    }

    const groupOf=(G)=>[...M.groups.values()].find((g)=>g.address===G);
    function igmp(rid,G) {
      const r=M.receivers.get(rid), g=groupOf(G), j=g&&r?.joins.find((x)=>x.group===g.id);
      if (!j) return {accepted:false,joined:false,why:(r?.name??rid)+" has not joined "+G+"."};
      if (!covers(M.ssm,G)) return {accepted:true,joined:true,mode:"exclude",sources:[]};
      if (r.igmp<3) return {accepted:false,joined:true,why:"IGMPv2 report for "+G+" in the SSM range "+M.ssm+": IGMPv2 cannot name a source, so IOS XE ignores it (no ip igmp ssm-map); no state is created."};
      if (!j.sources?.length) return {accepted:false,joined:true,why:"IGMPv3 EXCLUDE report for "+G+" in the SSM range "+M.ssm+": SSM needs INCLUDE with a source; ignored."};
      return {accepted:true,joined:true,mode:"include",sources:j.sources.map((s)=>M.sources.get(s).ip)};
    }

    // A join hop by hop from router X toward the RP of G (*,G) or toward source S (S,G). Each hop: {router, rpf, neighbor,
    // up (upstream router), upIface (its interface toward this router)}; the last one is final (the RP, or the source's
    // router) or fails: {fail:"rpf-none"|"invalid-rp"|"loop"|"no-rp", …}.
    function joinPath(X0,G,S) {
      const rp=S?null:rpOf(X0,G), target=S??rp?.address, hops=[];
      if (!S&&(!rp||rp.ssm)) return [{router:X0,fail:"no-rp"}];
      const fhrOf=(ip)=>[...I.nets.values()].find((n)=>!n.loopback&&covers(n.prefix,ip))?.router;
      let X=X0;
      for (let guard=0;guard<16;guard++) {
        if (S?fhrOf(S)===X:ownerRouter(target)===X) { hops.push({router:X,final:true,rpf:rpf(X,target)}); return hops; }
        const r=rpf(X,target);
        if (!r||!r.neighbor) { hops.push({router:X,rpf:r,fail:"rpf-none"}); return hops; }
        hops.push({router:X,rpf:r,neighbor:r.neighbor,up:r.nbrRouter,upIface:r.nbrIface,ownIp:r.ownIp});
        const Y=r.nbrRouter;
        if (!S) { const theirs=rpOf(Y,G); if (theirs?.address!==target) { hops.push({router:Y,fail:"invalid-rp",rp:target,own:theirs?.address??null,from:r.ownIp}); return hops; } }
        if (hops.some((h)=>h.router===Y)) { hops.push({router:Y,fail:"loop"}); return hops; }
        X=Y;
      }
      return hops;
    }

    function tree(G,Sip) {
      const g=groupOf(G), src=[...M.sources.values()].find((s)=>s.ip===Sip);
      const srcNet=src?I.nets.get(src.network):[...I.nets.values()].find((n)=>!n.loopback&&covers(n.prefix,Sip));
      const fhr=srcNet?.router, routers={}, failures=[];
      const at=(X)=>routers[X]??(routers[X]={});
      const addOil=(e,iface,to,why)=>{ if (!e.oil.some((o)=>o.iface===iface)) e.oil.push({iface,to,why}); };
      const sgAt=(X,flags)=>{
        const e=at(X);
        if (!e.sg) {
          const r=X===fhr?{iface:srcNet.interface,neighbor:null,connected:true}:rpf(X,Sip);
          e.sg={iif:r?.iface??null,rpfNbr:r?.neighbor??null,rpf:r,flags,oil:[]};
        }
        return e.sg;
      };
      // The LHRs: one per receiver network, its OIL entry the network's interface (one per interface, never per receiver).
      const lhrs=[];
      for (const r of M.receivers.values()) {
        const s=igmp(r.id,G);
        if (!s.joined) continue;
        if (!s.accepted) { failures.push({router:M.lans.get(r.vlan).dr.router,kind:"igmp",receiver:r.id,why:s.why}); continue; }
        if (s.mode==="include"&&!s.sources.includes(Sip)) continue;
        const lan=M.lans.get(r.vlan), n={...I.nets.get(r.network),router:lan.dr.router,interface:lan.iface};   // only the VLAN's DR joins and forwards onto it
        if (!net.up(n.router)) { failures.push({router:n.router,kind:"down",receiver:r.id}); continue; }
        let l=lhrs.find((x)=>x.router===n.router);
        if (!l) lhrs.push(l={router:n.router,nets:[],receivers:[]});
        if (!l.nets.some((x)=>x.id===n.id)) l.nets.push(n);
        l.receivers.push(r.id);
      }
      const base={group:g??null,G,S:Sip,source:src??null,fhr,routers,failures,lhrs,mac:groupMac(G)};
      if (fhr&&net.up(fhr)) sgAt(fhr,"FT");
      // A join hop by hop: each upstream router adds the interface toward the joiner to its entry's OIL.
      const join=(X,kind,entryOf)=>{
        const hops=joinPath(X,G,kind==="sg"?Sip:undefined);
        for (const h of hops) if (h.up&&!h.fail) {
          const next=hops[hops.indexOf(h)+1];
          if (next?.fail) break;
          addOil(entryOf(h.up),h.upIface,h.router,"PIM join from "+R(h.router).name);
        }
        const last=hops.at(-1);
        if (last.fail) failures.push({router:last.router,kind:last.fail,rp:last.rp,own:last.own,from:last.from});
        return {hops,ok:!last.fail};
      };
      if (covers(M.ssm,G)) {
        for (const l of lhrs) {
          const e=sgAt(l.router,l.router===fhr?"sT":"sTI");
          for (const n of l.nets) addOil(e,n.interface,n.id,"IGMPv3 INCLUDE report");
          if (l.router!==fhr) join(l.router,"sg",(Y)=>sgAt(Y,Y===fhr?"sT":"sT"));
        }
        if (routers[fhr]?.sg) routers[fhr].sg.flags="sT";
        return {...base,mode:"ssm",rp:null};
      }
      const rpCfg=M.rps.filter((r)=>covers(r.groups,G)).sort((a,b)=>lenOf(b.groups)-lenOf(a.groups))[0];
      if (!rpCfg) {
        for (const l of lhrs) { at(l.router).starG={rp:null,iif:null,rpfNbr:null,flags:"SJC",oil:l.nets.map((n)=>({iface:n.interface,to:n.id,why:"IGMP report"}))}; failures.push({router:l.router,kind:"no-rp"}); }
        if (!lhrs.length) failures.push({router:fhr,kind:"no-rp"});
        return {...base,mode:"none",rp:null};
      }
      const rpRouter=ownerRouter(rpCfg.address), rp={...rpCfg,router:rpRouter};
      const starAt=(X)=>{
        const e=at(X);
        if (!e.starG) {
          const mine=rpOf(X,G), r=X===ownerRouter(mine.address)?null:rpf(X,mine.address);
          e.starG={rp:mine.address,iif:r?.iface??null,rpfNbr:r?.neighbor??null,rpf:r,flags:"S",oil:[]};
        }
        return e.starG;
      };
      // (*,G): every LHR joins toward the RP.
      const onRpt=[];
      for (const l of lhrs) {
        const e=starAt(l.router); e.flags=flow.sptInfinity?"SC":"SJC";
        for (const n of l.nets) addOil(e,n.interface,n.id,"IGMP report");
        if (l.router===rpRouter||join(l.router,"starG",starAt).ok) onRpt.push(l);
      }
      if (rpRouter&&routers[rpRouter]?.starG) Object.assign(routers[rpRouter].starG,{iif:"Null",rpfNbr:null});
      // SPT switchover (spt-threshold 0) at every LHR the shared tree reached; (S,G,rpt) prunes toward the RP.
      const pruned=new Map(), P=(Y)=>pruned.get(Y)??(pruned.set(Y,new Set()),pruned.get(Y)), spt=new Set();
      if (!flow.sptInfinity) for (const l of onRpt) {
        if (l.router===rpRouter||l.router===fhr) continue;
        const e=sgAt(l.router,"JT");
        for (const n of l.nets) addOil(e,n.interface,n.id,"IGMP report (inherited from (*,G))");
        const sp=join(l.router,"sg",(Y)=>sgAt(Y,Y===fhr?"FT":"T"));
        if (sp.ok) for (const h of sp.hops) spt.add(h.router);
      }
      // (S,G,rpt) prunes toward the RP: a router on the source tree whose RPF neighbour for S differs from the one for the
      // RP needs nothing of S from the shared tree, and neither does one whose (*,G) OIL is entirely pruned for S.
      const sent=new Set();
      for (let changed=true,n=0;changed&&n<32;n++) {
        changed=false;
        for (const [X,e] of Object.entries(routers)) {
          if (X===rpRouter||!e.starG?.rpfNbr||sent.has(X)) continue;
          const onSpt=spt.has(X)&&e.sg&&e.sg.rpfNbr!==e.starG.rpfNbr, left=e.starG.oil.filter((o)=>!P(X).has(o.iface));
          if (onSpt||!left.length) { P(e.starG.rpf.nbrRouter).add(e.starG.rpf.nbrIface); sent.add(X); changed=true; e.starG.rptPrune=true; }
        }
      }
      // The RP joins the source while its shared tree still needs S.
      if (rpRouter&&net.up(rpRouter)&&rpRouter!==fhr) {
        const left=(routers[rpRouter]?.starG?.oil??[]).filter((o)=>!pruned.get(rpRouter)?.has(o.iface));
        const e=sgAt(rpRouter,left.length?"T":"PT");
        if (left.length) { for (const o of left) addOil(e,o.iface,o.to,"inherited from (*,G)"); join(rpRouter,"sg",(Y)=>sgAt(Y,Y===fhr?"FT":"T")); }
        else if (routers[rpRouter]?.starG) e.prunedBy=[...pruned.get(rpRouter)??[]];
      }
      // A router left with an (S,G) entry and a null OIL is pruned (flag P); the others keep their flags.
      for (const [X,e] of Object.entries(routers)) if (e.sg&&X!==fhr&&X!==rpRouter&&!e.sg.oil.length) e.sg.flags="P";
      return {...base,mode:"asm",rp,pruned};
    }
    return {rpOf,rpf,igmp,tree,joinPath,net,pimOn,pimOff,wrongRp,down,groupOf,ownerRouter,mroutes:flow.mroute?M.mroutes:[]};
  }
  return {state,groupMac,covers};
})();

if (typeof module!=="undefined") module.exports=CampusMcast;
