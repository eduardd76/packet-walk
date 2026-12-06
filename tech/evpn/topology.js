"use strict";
// VXLAN EVPN switch editor hooks: the leaf fields, smart defaults for new switches, and the
// "show nve peers" (NX-OS), "show vxlan vtep" (Arista EOS), "show ethernet-switching vxlan-tunnel-end-point remote" (Junos) and "show interface vxlan vteps" (AOS-CX), "show tunnel vxlan-tunnel all" (SR Linux) and "show vxlan remote vni" (Enterprise SONiC) imports. Pure functions, wired into the core's Switches dialog through ui.topology.
const EvpnTopology = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {next}=Core.topology, net=Core.net;
  const limits={leaves:24,spines:8};

  // The next router MAC. Labs often number them like 5254.0001.0001, 5254.0002.0002: keep that pattern
  // when every existing MAC follows it, otherwise take the MAC after the highest one.
  function nextRmac(macs) {
    const pattern=macs.map((m)=>/^([0-9a-f]{4})\.(\d{4})\.\2$/i.exec(m??""));
    if (pattern.length&&pattern.every(Boolean)&&new Set(pattern.map((m)=>m[1].toLowerCase())).size===1) {
      const used=new Set(macs.map((m)=>m.toLowerCase()));
      for (let n=Math.max(...pattern.map((m)=>Number(m[2])))+1;n<=9999;n++) {
        const group=String(n).padStart(4,"0"), mac=pattern[0][1]+"."+group+"."+group;
        if (!used.has(mac.toLowerCase())) return mac;
      }
    }
    return net.nextMac(macs,"5254.0001.0001");
  }
  const newLeaf=(cfg)=>({id:next(cfg.leaves.map(({id})=>id),"leaf"),name:next(cfg.leaves.map(({name})=>name),"Leaf-"),
    vtep:net.nextIp(cfg.leaves.map(({vtep})=>vtep),"10.0.0.1"),rmac:nextRmac(cfg.leaves.map(({rmac})=>rmac))});
  const newSpine=(cfg)=>({id:next(cfg.spines.map(({id})=>id),"spine"),name:next(cfg.spines.map(({name})=>name),"Spine-")});

  // text: "show nve peers" output from one or more leaves. Every peer VTEP that is not a leaf yet becomes
  // a new leaf, linked to every spine; known VTEPs keep their leaf and take the router MAC from the output.
  // Returns {leaves, spines, links, notes}.
  function parseNvePeers(text,cfg) {
    if (typeof text!=="string"||!text.trim()) throw new Error("Paste the output of show nve peers first.");
    if (text.length>524288) throw new Error("Paste under 512 KB of switch output.");
    const peers=new Map();
    for (const line of text.split(/\r?\n/)) {
      const m=/^\s*nve\d+\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\S+)(.*)$/i.exec(line);
      if (!m||net.ipNumber(m[1])===null) continue;
      const mac=/\b([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\b/i.exec(m[3])?.[1];
      peers.set(m[1],{ip:m[1],state:m[2],rmac:mac??peers.get(m[1])?.rmac});
    }
    if (!peers.size) throw new Error("No peers found. Paste lines like \"nve1  10.0.0.2  Up  CP  01:15:09 5254.0002.0002\" from show nve peers.");
    return addPeers(peers,cfg,["A switch does not list itself as a peer: add the leaf you ran the command on if it is missing. Spines are not in this output, so they stay as they are."]);
  }

  // text: EOS "show vxlan vtep" output. It lists remote VTEP addresses only (no router MAC and no state), so
  // new leaves get the next router MAC in the lab's pattern.
  function parseVxlanVtep(text,cfg) {
    if (typeof text!=="string"||!text.trim()) throw new Error("Paste the output of show vxlan vtep first.");
    if (text.length>524288) throw new Error("Paste under 512 KB of switch output.");
    const peers=new Map();
    for (const line of text.split(/\r?\n/)) {
      const m=/^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+.*\b(unicast|flood)\b/i.exec(line);
      if (m&&net.ipNumber(m[1])!==null) peers.set(m[1],{ip:m[1],state:"up"});
    }
    if (!peers.size) throw new Error("No VTEPs found. Paste lines like \"10.0.0.2        unicast, flood\" from show vxlan vtep.");
    return addPeers(peers,cfg,["A switch does not list itself: add the leaf you ran the command on if it is missing. Spines are not in this output, so they stay as they are.",
      "show vxlan vtep has no router MACs: new leaves get the next one in the lab’s pattern. Take the real one from show bgp evpn route-type mac-ip detail (Router MAC) and edit it."]);
  }

  // text: Junos "show ethernet-switching vxlan-tunnel-end-point remote" output. Rows under the RVTEP-IP header are
  // "<remote VTEP> [<L2-RTT>, recent releases] <IFL-Idx> [vtep.<n>] <NH-Id> …"; the VNID / MC-Group-IP lines under each start with a number, not an
  // address. The local source VTEP (SVTEP-IP on lo0.0) is the leaf the command ran on, so it is added too. No router
  // MACs: new leaves get the next one in the lab's pattern.
  function parseRemoteVteps(text,cfg) {
    if (typeof text!=="string"||!text.trim()) throw new Error("Paste the output of show ethernet-switching vxlan-tunnel-end-point remote first.");
    if (text.length>524288) throw new Error("Paste under 512 KB of switch output.");
    if (!/\bRVTEP-IP\b/.test(text)) throw new Error("No RVTEP-IP table found. Paste the output of show ethernet-switching vxlan-tunnel-end-point remote (Junos).");
    const peers=new Map();
    let local=null;
    for (const line of text.split(/\r?\n/)) {
      const src=/^\s*\S+\s+\d+\s+(\d{1,3}(?:\.\d{1,3}){3})\s+lo0\.\d+\b/.exec(line);
      if (src&&net.ipNumber(src[1])!==null) { local=src[1]; continue; }
      const m=/^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(?:[A-Za-z][\w.-]*\s+)?\d+\s+(?:vtep\.\d+\s+)?\d+\b/.exec(line);
      if (m&&net.ipNumber(m[1])!==null) peers.set(m[1],{ip:m[1],state:"up"});
    }
    if (!peers.size) throw new Error("No RVTEP-IP rows found. Paste lines like \" 10.0.0.2   586   vtep.32769   1752   RNVE\" from show ethernet-switching vxlan-tunnel-end-point remote.");
    if (local&&!peers.has(local)&&!cfg.leaves.some((l)=>l.vtep===local)) peers.set(local,{ip:local,state:"up"});
    return addPeers(peers,cfg,[(local?"The source VTEP "+local+" (lo0.0) is the leaf you ran the command on; it is included. ":"")+"Spines are not in this output, so they stay as they are.",
      "The output has no router MACs: new leaves get the next one in the lab’s pattern. Take the real one from show evpn l3-context extensive (Router MAC) and edit it."]);
  }

  // text: AOS-CX "show interface vxlan vteps" output. Each tunnel row starts with "<source VTEP> <destination VTEP>", then
  // origin (evpn, static), status (operational …), VNI and the VLAN or VRF; one row per VNI, so a VTEP repeats. The source is
  // the leaf the command ran on, so it is added too. No router MACs: new leaves get the next one in the lab's pattern.
  function parseVxlanVteps(text,cfg) {
    if (typeof text!=="string"||!text.trim()) throw new Error("Paste the output of show interface vxlan vteps first.");
    if (text.length>524288) throw new Error("Paste under 512 KB of switch output.");
    const peers=new Map();
    let local=null;
    for (const line of text.split(/\r?\n/)) {
      const m=/^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\b(.*)$/.exec(line);
      if (!m||net.ipNumber(m[1])===null||net.ipNumber(m[2])===null) continue;
      local??=m[1];
      const status=/\b(operational|up)\b/i.test(m[3])?"up":(/\b(down|configured|not[-\s]?operational)\b/i.exec(m[3])?.[1]??"up");
      // A VTEP that is operational for any VNI stays up.
      if (peers.get(m[2])?.state!=="up") peers.set(m[2],{ip:m[2],state:status});
    }
    if (!peers.size) throw new Error("No VTEPs found. Paste lines like \"10.0.0.1   10.0.0.2   evpn   operational   10010\" from show interface vxlan vteps.");
    if (local&&!peers.has(local)&&!cfg.leaves.some((l)=>l.vtep===local)) peers.set(local,{ip:local,state:"up"});
    return addPeers(peers,cfg,[(local?"The source VTEP "+local+" is the leaf you ran the command on; it is included. ":"")+"Spines are not in this output, so they stay as they are.",
      "show interface vxlan vteps has no router MACs: new leaves get the next one in the lab’s pattern. Take the real one from show bgp l2vpn evpn (the Router MAC of a leaf’s routes) and edit it."]);
  }

  // text: SR Linux "show tunnel vxlan-tunnel all" output, a bordered table with one row per remote VTEP:
  // "| <VTEP address> | <index> | <bridge instances> | <last change> |". Only bordered rows count, so other vendors' output is
  // rejected. The local VTEP (system0.0) is not listed, and there are no router MACs: new leaves get the next one in the lab's pattern.
  function parseVxlanTunnels(text,cfg) {
    if (typeof text!=="string"||!text.trim()) throw new Error("Paste the output of show tunnel vxlan-tunnel all first.");
    if (text.length>524288) throw new Error("Paste under 512 KB of switch output.");
    if (!/VTEP Address/i.test(text)&&!/\bVXLAN tunnels\b/i.test(text)) throw new Error("No VXLAN tunnel table found. Paste the output of show tunnel vxlan-tunnel all (SR Linux).");
    const peers=new Map();
    for (const line of text.split(/\r?\n/)) {
      const m=/^\s*\|\s*(\d{1,3}(?:\.\d{1,3}){3})\s*\|/.exec(line);
      if (m&&net.ipNumber(m[1])!==null) peers.set(m[1],{ip:m[1],state:"up"});
    }
    if (!peers.size) throw new Error("No VTEPs found. Paste rows like \"| 10.0.0.2 | 160078821962 | 1 | …\" from show tunnel vxlan-tunnel all.");
    return addPeers(peers,cfg,["The leaf you ran the command on is not listed: add it if it is missing. Spines are not in this output, so they stay as they are.",
      "show tunnel vxlan-tunnel all has no router MACs: new leaves get the next one in the lab’s pattern. Take the real one from show network-instance default protocols bgp routes evpn route-type 5 detail (Router MAC) and edit it."]);
  }

  // text: Enterprise SONiC "show vxlan remote vni" output (Management Framework CLI), one row per VLAN and remote VTEP:
  // "<Vlan<n>> <remote VTEP> [<group: internal|external>] <VNI>" under a "Vlan Tunnel Group VNI" header (Dell's DCI guide shows
  // the Group column). Only rows that start with Vlan<n> and an address count, so other vendors' output is rejected. The local
  // VTEP is not listed, and there are no router MACs: new leaves get the next one in the lab's pattern.
  function parseVxlanRemoteVni(text,cfg) {
    if (typeof text!=="string"||!text.trim()) throw new Error("Paste the output of show vxlan remote vni first.");
    if (text.length>524288) throw new Error("Paste under 512 KB of switch output.");
    const peers=new Map();
    for (const line of text.split(/\r?\n/)) {
      const m=/^\s*Vlan\d+\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(?:[A-Za-z][\w-]*\s+)?\d+\s*$/.exec(line);
      if (m&&net.ipNumber(m[1])!==null) peers.set(m[1],{ip:m[1],state:"up"});
    }
    if (!peers.size) throw new Error("No remote VTEPs found. Paste rows like \"Vlan10   10.0.0.2   internal   10010\" from show vxlan remote vni (Enterprise SONiC).");
    return addPeers(peers,cfg,["The leaf you ran the command on is not listed: add it if it is missing. Spines are not in this output, so they stay as they are.",
      "show vxlan remote vni has no router MACs: new leaves get the next one in the lab’s pattern. Take the real one from show bgp l2vpn evpn route (the Router MAC of a leaf’s routes) and edit it."]);
  }

  function addPeers(peers,cfg,extraNotes) {
    // A vPC/MLAG pair is listed by its shared VTEP, not by its members: never a new leaf.
    const shared=[];
    for (const pair of cfg.vpcPairs??[]) if (peers.delete(pair.vip)) shared.push(pair.vip+" is the shared VTEP of pair "+pair.name+", not a new leaf.");
    const leaves=cfg.leaves.map((l)=>({...l}));
    let added=0, updated=0;
    for (const peer of peers.values()) {
      const known=leaves.find((l)=>l.vtep===peer.ip);
      if (known) { if (peer.rmac&&peer.rmac.toLowerCase()!==known.rmac.toLowerCase()) { known.rmac=peer.rmac; updated++; } continue; }
      const leaf=newLeaf({leaves,spines:cfg.spines});
      leaves.push({...leaf,vtep:peer.ip,rmac:peer.rmac&&!leaves.some((l)=>l.rmac.toLowerCase()===peer.rmac.toLowerCase())?peer.rmac:leaf.rmac});
      added++;
    }
    if (leaves.length>limits.leaves) throw new Error("That makes "+leaves.length+" leaves; Packet Walk draws up to "+limits.leaves+". Paste fewer peers.");
    const links=[...cfg.links.map(([a,b])=>[a,b]),...leaves.slice(cfg.leaves.length).flatMap(({id})=>cfg.spines.map((s)=>[id,s.id]))];
    const down=[...peers.values()].filter((p)=>!/^up$/i.test(p.state)).length;
    const notes=["Read "+peers.size+(peers.size===1?" peer":" peers")+": "+added+" new "+(added===1?"leaf":"leaves")+" (linked to every spine)"+
      (updated?", "+updated+" router "+(updated===1?"MAC":"MACs")+" updated":"")+(down?"; "+down+" not Up":"")+".",...shared,...extraNotes];
    return {leaves,spines:cfg.spines.map((s)=>({...s})),links,notes};
  }

  return {limits,nextRmac,newLeaf,newSpine,parseNvePeers,parseVxlanVtep,parseRemoteVteps,parseVxlanVteps,parseVxlanTunnels,parseVxlanRemoteVni};
})();

if (typeof module!=="undefined") module.exports=EvpnTopology;
