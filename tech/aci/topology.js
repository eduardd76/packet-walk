"use strict";
// Cisco ACI switch editor hooks: the leaf fields, smart defaults for new switches, and the APIC import.
// Pure functions, wired into the core's Switches dialog through ui.topology in pack.js.
const AciTopology = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {next,fullMesh}=Core.topology, net=Core.net;
  const limits={leaves:24,spines:8};

  const newLeaf=(cfg)=>({id:next(cfg.leaves.map(({id})=>id),"l"),name:next(cfg.leaves.map(({name})=>name),"Leaf "),
    tep:net.nextIp(cfg.leaves.map(({tep})=>tep),"10.0.0.64")});
  const newSpine=(cfg)=>({id:next(cfg.spines.map(({id})=>id),"s"),name:next(cfg.spines.map(({name})=>name),"Spine ")});

  // Every top-level JSON value in the text: one document, or several pasted one after another
  // (for example the topSystem output followed by the fabricLink output).
  function documents(text) {
    try { return [JSON.parse(text)]; } catch { /* several documents: split them below */ }
    const out=[];
    let depth=0, start=-1, quoted=false, escaped=false;
    for (let i=0;i<text.length;i++) {
      const c=text[i];
      if (quoted) { if (escaped) escaped=false; else if (c==="\\") escaped=true; else if (c==="\"") quoted=false; continue; }
      if (c==="\"") quoted=true;
      else if (c==="{"||c==="[") { if (!depth++) start=i; }
      else if ((c==="}"||c==="]")&&depth>0&&!--depth) {
        try { out.push(JSON.parse(text.slice(start,i+1))); } catch { throw new Error("The paste is not valid JSON near character "+start+"."); }
      }
    }
    return out;
  }
  // APIC objects of the classes we read, from REST (/api/class/topSystem.json) or moquery -o json output.
  function collect(value,found,depth=0) {
    if (depth>4||!value||typeof value!=="object") return;
    if (Array.isArray(value)) { for (const item of value) collect(item,found,depth+1); return; }
    for (const cls of ["topSystem","fabricNode","fabricLink"]) if (value[cls]?.attributes) found[cls].push(value[cls].attributes);
    if (value.imdata) collect(value.imdata,found,depth+1);
  }

  // text: pasted APIC JSON. Returns {leaves, spines, links, notes}. Leaf and spine IDs follow the sample's
  // convention ("l"+node ID, "s"+node ID), so a fabric with nodes 101/102/201/202 keeps the sample's use
  // cases; a switch that already exists with the same name or TEP keeps its ID, so endpoints stay on it.
  function parseApic(text,cfg) {
    if (typeof text!=="string"||!text.trim()) throw new Error("Paste the JSON output of moquery -c topSystem -o json first.");
    if (text.length>524288) throw new Error("Paste under 512 KB of APIC output.");
    const found={topSystem:[],fabricNode:[],fabricLink:[]};
    for (const doc of documents(text)) collect(doc,found);
    const systems=new Map();
    for (const a of [...found.fabricNode,...found.topSystem]) if (/^\d+$/.test(String(a.id??""))) systems.set(String(a.id),{...systems.get(String(a.id)),...a});
    const all=[...systems.values()].sort((a,b)=>Number(a.id)-Number(b.id));
    const leaves=all.filter((a)=>a.role==="leaf"), spines=all.filter((a)=>a.role==="spine");
    const controllers=all.filter((a)=>a.role==="controller").length, other=all.length-leaves.length-spines.length-controllers;
    if (!leaves.length||!spines.length) throw new Error("Found "+leaves.length+" leaves and "+spines.length+" spines. Paste topSystem (or fabricNode) objects "+
      "with role leaf and spine, from moquery -c topSystem -o json or /api/class/topSystem.json.");
    if (leaves.length>limits.leaves) throw new Error("The paste lists "+leaves.length+" leaves; Packet Walk draws up to "+limits.leaves+". Remove some from the paste.");
    if (spines.length>limits.spines) throw new Error("The paste lists "+spines.length+" spines; Packet Walk draws up to "+limits.spines+". Remove some from the paste.");
    for (const a of leaves) if (net.ipNumber(a.address)===null||a.address==="0.0.0.0")
      throw new Error("Leaf "+(a.name||a.id)+" (node "+a.id+") has no TEP address in the paste. topSystem carries it as \"address\".");
    const used=new Set();
    const sameAs=(a,existing)=>existing.find((s)=>s.name===a.name||(a.address&&s.tep===a.address));
    const idFor=(a,prefix,existing)=>{
      const same=sameAs(a,existing);
      let id=same&&!used.has(same.id)?same.id:prefix+a.id;
      if (used.has(id)) id=next([...used],prefix);
      used.add(id);
      return id;
    };
    const byNode=new Map();
    const outLeaves=leaves.map((a)=>{ const id=idFor(a,"l",cfg.leaves??[]); byNode.set(a.id,id); const role=sameAs(a,cfg.leaves??[])?.role;
      return {id,name:a.name||"Leaf "+a.id,tep:a.address,...(role?{role}:{})}; });
    const outSpines=spines.map((a)=>{ const id=idFor(a,"s",cfg.spines??[]); byNode.set(a.id,id); return {id,name:a.name||"Spine "+a.id}; });
    const leafIds=new Set(outLeaves.map(({id})=>id)), spineIds=new Set(outSpines.map(({id})=>id));
    const notes=["Found "+outLeaves.length+(outLeaves.length===1?" leaf":" leaves")+" and "+outSpines.length+(outSpines.length===1?" spine":" spines")+
      (controllers?" ("+controllers+(controllers===1?" controller":" controllers")+" ignored)":"")+(other?"; "+other+" other nodes ignored":"")+"."];
    let links;
    if (found.fabricLink.length) {
      const pairs=new Map();
      let skipped=0;
      for (const l of found.fabricLink) {
        const [a,b]=[byNode.get(String(l.n1)),byNode.get(String(l.n2))];
        const pair=leafIds.has(a)&&spineIds.has(b)?[a,b]:leafIds.has(b)&&spineIds.has(a)?[b,a]:null;
        if (pair) pairs.set(pair.join("/"),pair); else skipped++;
      }
      links=[...pairs.values()];
      notes.push(links.length+" leaf-spine links from "+found.fabricLink.length+" fabricLink objects"+(skipped?" ("+skipped+" not between a listed leaf and spine)":"")+".");
    } else {
      links=fullMesh([...leafIds],[...spineIds]);
      notes.push("No fabricLink objects in the paste, so every leaf is linked to every spine. Add moquery -c fabricLink -o json to use the real cabling.");
    }
    return {leaves:outLeaves,spines:outSpines,links,notes};
  }

  return {limits,newLeaf,newSpine,parseApic};
})();

if (typeof module!=="undefined") module.exports=AciTopology;
