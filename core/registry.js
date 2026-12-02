"use strict";
// Packet Walk core registry. Technology packs (tech/<id>/pack.js) register here; the app, the scene,
// and the contract tests read only this interface. See docs/TECH-PACK.md for the full contract.
// Classic script on purpose: index.html must work when opened from disk, where ES modules are blocked.

const PacketWalk = (() => {
  const techs = new Map();
  const required = ["id","name","sample","validate","trace","useCases"];

  // Register a technology pack. Throws early, with a readable message, if the pack is incomplete.
  function registerTech(pack) {
    const missing = required.filter((key)=>pack?.[key]===undefined);
    if (missing.length) throw new Error("Tech pack "+(pack?.id??"?")+" is missing: "+missing.join(", "));
    if (techs.has(pack.id)) throw new Error("Tech pack "+pack.id+" is registered twice.");
    techs.set(pack.id, pack);
    return pack;
  }

  // ---- Layout helpers a pack can use to place devices in the 3D scene ----
  // Two-tier Clos (leaf/spine). Up to 4 leaves: one row of open chassis in front, spines behind and above
  // (a 2-leaf, 2-spine fabric keeps the exact coordinates it always had). More leaves: the leaves the packet uses
  // ("focus", at most a few) stay open in the front row, in config order; every other leaf is drawn compact
  // (closed, name only) in rows behind them, and the spines move back above those rows. The scene scales the
  // whole view to fit. Without a focus list every leaf stays open in one row, as before.
  const leafGap=9.6, compactGap=2.6, compactRow=1.6;
  function fabric(leafIds, spineIds, focus) {
    const round=(v)=>Math.round(v*1000)/1000;
    const row=(ids,gap,y,z)=>ids.map((id,i)=>[id,[round((i-(ids.length-1)/2)*gap),y,round(z)]]);
    const wanted=new Set(focus??[]);
    const open=leafIds.length<=4||!leafIds.some((id)=>wanted.has(id))?leafIds:leafIds.filter((id)=>wanted.has(id));
    if (open.length===leafIds.length)
      return {xyz:Object.fromEntries([...row(leafIds,leafGap,.6,.1),...row(spineIds,spineIds.length>4?2.8:6.6,3.1,-2.9)]),compact:new Set()};
    const rest=leafIds.filter((id)=>!wanted.has(id));
    // At most 3 rows, at least 6 per row: wide and shallow suits the wide viewport. Nearest row first.
    const cols=Math.min(rest.length,Math.max(6,Math.ceil(rest.length/3)));
    const rows=Array.from({length:Math.ceil(rest.length/cols)},(_,i)=>rest.slice(i*cols,(i+1)*cols));
    const front=-3.1, back=front-(rows.length-1)*compactRow;
    // Spines closer together than in the small layout, so they span about as much as the leaf rows.
    return {xyz:Object.fromEntries([...row(open,leafGap,.6,.1),
      ...rows.flatMap((ids,i)=>row(ids,compactGap,.6,front-i*compactRow)),
      ...row(spineIds,spineIds.length>4?2.8:4.4,3.1,back-2.3)]),compact:new Set(rest)};
  }
  const clos=(leafIds,spineIds,focus)=>fabric(leafIds,spineIds,focus).xyz;

  // ---- Topology helpers for the switch editor and importers (technology-neutral) ----
  // next(["l101","l102"]) → "l103"; next(["Leaf-1","Leaf-2"]) → "Leaf-3". Keeps the prefix and zero padding
  // of the highest numbered value and never returns one already in use.
  function next(values, fallback) {
    const used=new Set(values);
    const numbered=values.map((v)=>/^(.*?)(\d+)$/.exec(String(v))).filter(Boolean);
    const top=numbered.sort((a,b)=>Number(b[2])-Number(a[2]))[0];
    const [prefix,width,start]=top?[top[1],top[2].length,Number(top[2])+1]:[fallback,1,values.length+1];
    for (let n=start;;n++) { const value=prefix+String(n).padStart(width,"0"); if (!used.has(value)) return value; }
  }
  const fullMesh=(leafIds,spineIds)=>leafIds.flatMap((leaf)=>spineIds.map((spine)=>[leaf,spine]));
  // refs: [{list, key, label}] from the pack, e.g. {list:"endpoints", key:"leaf", label:"endpoint"}.
  // Returns every config item that points at a leaf not in leafIds (or at one given leaf).
  // A ref names a list and the key holding a leaf ID; with within, the key is on the items of a nested list
  // (e.g. firewalls[].interfaces[].leaf), and the user is reported as "parentId/childId".
  const refItems=(cfg,{list,within})=>(cfg[list]??[]).flatMap((item)=>within?
    (item[within]??[]).map((child)=>({item:child,id:item.id+"/"+child.id,name:(item.name??item.id)+" "+child.id})):[{item,id:item.id,name:item.name??item.id}]);
  function leafUsers(cfg, refs, test) {
    return (refs??[]).flatMap((ref)=>refItems(cfg,ref).filter(({item})=>test(item[ref.key]))
      .map(({item,id,name})=>({list:ref.list,key:ref.key,label:ref.label,id,name,leaf:item[ref.key]})));
  }
  // A new config with the leaves, spines and links replaced. moves = {oldLeafId: newLeafId} re-homes what
  // pointed at a removed leaf. Links to devices that no longer exist are dropped. The caller validates.
  function applyTopology(cfg, topo, refs, moves={}) {
    const next=JSON.parse(JSON.stringify(cfg));
    next.leaves=topo.leaves.map((l)=>({...l}));
    next.spines=topo.spines.map((s)=>({...s}));
    const leafIds=new Set(next.leaves.map(({id})=>id)), spineIds=new Set(next.spines.map(({id})=>id));
    next.links=topo.links.filter(([a,b])=>leafIds.has(a)&&spineIds.has(b)).map(([a,b])=>[a,b]);
    for (const ref of refs??[]) for (const {item} of refItems(next,ref)) if (moves[item[ref.key]]) item[ref.key]=moves[item[ref.key]];
    return next;
  }
  const topology={next,fullMesh,leafUsers,applyTopology};

  // ---- Use-case kit: the generic half of a pack's useCases API ----
  // A pack supplies what is technology-specific (schema, typeLabels, packs, resolveFlow, available,
  // entitiesFor); the kit adds find, label, applyValues (mapping form → config), and resolve
  // ({type.id.key} and {topLevelKey} placeholders in verify commands).
  function useCaseKit(spec) {
    const {schema,typeLabels,resolveFlow}=spec;
    // A type is a list key of the lab, or a path to a nested list ("mcast/sources" → cfg.mcast.sources).
    const find=(cfg,type,id)=>{const list=String(type).split("/").reduce((o,k)=>o?.[k],cfg);return Array.isArray(list)?list.find((item)=>item?.id===id):undefined;};
    const label=(preset,cfg)=>{
      const flow=resolveFlow(preset,cfg);
      return preset.label.replace("{port}",flow.dstPort).replace("{protocol}",flow.protocol);
    };
    // Turn form text back into config values. Throws with a message that names the entity and field.
    function coerce(field,raw,where) {
      const text=typeof raw==="string"?raw.trim():raw;
      if (field.type==="bool") return Boolean(raw);
      if (field.optional&&text==="") return undefined;
      if (field.type==="int") {
        if (!/^\d+$/.test(text)) throw new Error(where+" · "+field.label+" needs a whole number.");
        return Number(text);
      }
      if (field.type==="list") {
        const parts=text.split(/[\s,]+/).filter(Boolean);
        if (!parts.length) throw new Error(where+" · "+field.label+" needs at least one entry.");
        return parts;
      }
      if (field.type==="ports") {
        const parts=text.split(/[\s,]+/).filter(Boolean);
        if (!parts.length||parts.some((p)=>!/^\d+$/.test(p))) throw new Error(where+" · "+field.label+" needs port numbers separated by commas.");
        return parts.map(Number);
      }
      return text;
    }
    // values: [{type,id,key,raw}]. Returns a new config; the caller validates it.
    function applyValues(cfg,values) {
      const next=JSON.parse(JSON.stringify(cfg));
      for (const {type,id,key,raw} of values) {
        const item=find(next,type,id), field=schema[type]?.find((f)=>f.key===key);
        if (!item||!field) throw new Error("Unknown field "+type+"/"+id+"/"+key+".");
        const value=coerce(field,raw,typeLabels[type]+" "+(item.name||id));
        if (value===undefined) delete item[key]; else item[key]=value;
      }
      return next;
    }
    function resolve(template,cfg) {
      return template.replace(/\{([^}]+)\}/g,(match,path)=>{
        const [type,id,key]=path.split(".");
        const value=id===undefined?cfg[type]:find(cfg,type,id)?.[key];
        return value===undefined||typeof value==="object"?match:String(value);
      });
    }
    return {find,label,applyValues,resolve,...spec};
  }

  // ---- Small IPv4/MAC helpers shared by packs ----
  const net = {
    ipNumber(value) {
      if (typeof value!=="string"||!/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return null;
      const parts=value.split(".").map(Number);
      return parts.every((p)=>p<=255)?parts.reduce((a,b)=>a*256+b,0):null;
    },
    // "192.168.10.1/24" → {ip, length, size, network}; null if malformed.
    parsePrefix(text) {
      const [address,len]=String(text).split("/"), ip=net.ipNumber(address), length=Number(len);
      if (ip===null||!/^\d{1,2}$/.test(len??"")||length>32) return null;
      const size=2**(32-length);
      return {ip,length,size,network:Math.floor(ip/size)*size};
    },
    inPrefix: (prefix,ip) => Math.floor(ip/prefix.size)*prefix.size===prefix.network,
    isMac: (value) => typeof value==="string"&&/^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/i.test(value),
    ipString: (n) => [24,16,8,0].map((s)=>Math.floor(n/2**s)%256).join("."),
    // The next free host address after the highest one in use, inside that address's /24 (then below it).
    nextIp(addresses, fallback="10.0.0.1") {
      const nums=addresses.map(net.ipNumber).filter((n)=>n!==null), used=new Set(nums);
      if (!nums.length) return fallback;
      const top=Math.max(...nums), base=Math.floor(top/256)*256;
      for (const n of [...Array.from({length:254-top%256},(_,i)=>top+1+i),...Array.from({length:top%256},(_,i)=>top-1-i)])
        if (n%256>0&&n%256<255&&!used.has(n)) return net.ipString(n);
      for (let n=base+256;n<2**32;n+=1) if (n%256>0&&n%256<255&&!used.has(n)) return net.ipString(n);
      return fallback;
    },
    // Junos, AOS-CX, SR Linux, PAN-OS, FortiOS, Check Point Gaia and NVIDIA Cumulus Linux print MACs in colon form: 0050.5600.0101 → 00:50:56:00:01:01 (other values unchanged).
    colonMac: (mac) => net.isMac(mac)?mac.replace(/\./g,"").match(/../g).join(":").toLowerCase():mac,
    // Every dotted MAC in a text; exactly three groups, so a longer dotted value (an ESI) is left alone.
    colonMacs: (text) => typeof text==="string"?text.replace(/(?<![0-9a-f]\.)\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b(?!\.[0-9a-f])/gi,net.colonMac):text,
    // A run in colon form: step prose, facts and commands, the x-ray values (layer IDs and keys stay) and the outcome texts.
    // Layers and facts are copied, never edited in place, so values shared with other runs are untouched.
    colonRun(run) {
      const c=net.colonMacs, stack=(p)=>p&&p.map((l)=>({...l,fields:l.fields.map(([k,v])=>[k,c(v)])}));
      for (const k of ["deliverText","stopText","host"]) if (typeof run[k]==="string") run[k]=c(run[k]);
      if (run.packet) run.packet=stack(run.packet);
      for (const s of run.steps??[]) {
        for (const k of ["label","title","detail","result"]) if (typeof s[k]==="string") s[k]=c(s[k]);
        if (typeof s.badge?.text==="string") s.badge={...s.badge,text:c(s.badge.text)};
        if (s.facts) s.facts=s.facts.map((f)=>f.map(c));
        if (s.check) s.check={...s.check,cmd:c(s.check.cmd),why:c(s.check.why)};
        if (s.packet) s.packet=stack(s.packet);
      }
      return run;
    },
    macNumber: (mac) => net.isMac(mac)?parseInt(mac.replace(/\./g,""),16):null,
    macString: (n) => n.toString(16).padStart(12,"0").replace(/(.{4})(?=.)/g,"$1."),
    // The next MAC after the highest one in use (48-bit values fit a JS number exactly).
    nextMac(macs, fallback="0200.0000.0001") {
      const nums=macs.map(net.macNumber).filter((n)=>n!==null), used=new Set(nums);
      if (!nums.length) return fallback;
      let n=Math.max(...nums)+1;
      while (used.has(n)) n++;
      return net.macString(n%2**48);
    },
  };

  // The step where the packet is dropped: a step marked drop:true, else (a denied run) its first policy step, else -1.
  const dropIndex=(run)=>{
    const marked=run.steps.findIndex((s)=>s.drop);
    return marked>=0?marked:run.outcome==="deny"?run.steps.findIndex((s)=>s.id==="policy"):-1;
  };

  // A leg's colour (step.leg, 1-based): run.legs[i].color, else a default (leg 1 cyan, 2 violet, 3 ember); null without a leg.
  const legColor=(run,leg)=>leg?run.legs?.[leg-1]?.color??["#5cc8e6","#b28cff","#f0b48c"][leg-1]??"#7fb8a8":null;

  // The step a step continues from: its step.from (an earlier step: a replicated copy branches off there), else the one before; -1 for the first.
  const prior=(run,i)=>{
    const from=run.steps[i]?.from, at=from===undefined?-1:run.steps.findIndex((s)=>s.id===from);
    return at>=0&&at<i?at:i-1;
  };

  // The inspector's result line at step i: {text, bad} (bad lines are red). step.result wins; a step with drop:true
  // (one dropped copy of several) reads as dropped; a step with step.to names the endpoint it handed the copy to.
  const resultLine=(run,i)=>{
    const s=run.steps[i], policy=run.steps.findIndex(({id})=>id==="policy"), dropped=i===dropIndex(run)||Boolean(s.drop);
    const bad=s.id==="stop"||dropped;
    const text=s.result??(s.id==="deliver"&&!s.to?run.deliverText??"Delivered to "+run.host:
      s.id==="stop"?run.stopText??(run.outcome==="unsupported"?"Unsupported path":"No fabric path"):
      dropped?"Dropped on "+run.nodes[s.at].label:
      s.to?"Delivered to "+run.nodes[s.to].label:
      policy>=0&&i>=policy?"Permitted":"Evaluating flow");
    return {text,bad};
  };

  return {
    dropIndex,
    prior,
    resultLine,
    legColor,
    registerTech,
    useCaseKit,
    net,
    // A pack with dialects (vendors) returns its variant for the dialect asked for, else its first dialect.
    // A pack with flavors (one technology, several walks over the same lab) returns its variant for the flavor.
    tech: (id, dialect, flavor) => {
      const pack = techs.get(id);
      const v = pack?.dialects?.length ? pack.forDialect(pack.dialects.some(([d])=>d===dialect) ? dialect : pack.dialects[0][0]) : pack;
      if (!v?.flavors?.length) return v;
      return v.forFlavor(v.flavors.some(([f])=>f===flavor) ? flavor : v.flavors[0][0]);
    },
    // A flavor's label may differ per dialect (Campus: HSRP on Cisco, VRRP on HPE Aruba): with a dialect, the flavors
    // come from that dialect's variant; without one (or one the pack lacks), from the pack as registered.
    flavors: (id, dialect) => {
      const pack = techs.get(id);
      return (dialect && pack?.dialects?.some(([d])=>d===dialect) ? pack.forDialect(dialect) : pack)?.flavors ?? [];
    },
    dialects: (id) => techs.get(id)?.dialects ?? [],
    // Vendors: a dialect may name its vendor ([id, label, vendor]); a pack without dialects may name one (vendor).
    // The header picks a vendor first, then one of that vendor's technologies.
    vendorsOf: (id) => {
      const pack = techs.get(id);
      return pack?.dialects?.some((d)=>d[2]) ? [...new Set(pack.dialects.map((d)=>d[2]).filter(Boolean))] : pack?.vendor ? [pack.vendor] : [];
    },
    vendors: () => [...new Set([...techs.keys()].flatMap((id)=>PacketWalk.vendorsOf(id)))],
    techsFor: (vendor) => [...techs.values()].filter((t)=>PacketWalk.vendorsOf(t.id).includes(vendor)),
    dialectFor: (id, vendor) => techs.get(id)?.dialects?.find((d)=>d[2]===vendor)?.[0],
    // A ?vendor= value: a dialect ID (eos) or a vendor name in any case (arista) → the vendor name.
    vendorOfDialect: (value) => {
      if (!value) return undefined;
      const v = String(value).toLowerCase().replace(/\s+/g,""), all = [...techs.values()];
      return all.flatMap((t)=>t.dialects??[]).find((d)=>d[0]===v&&d[2])?.[2] ??
        all.flatMap((t)=>PacketWalk.vendorsOf(t.id)).find((name)=>name.toLowerCase().replace(/\s+/g,"")===v) ??
        // One word of a multi-word vendor name (aruba → HPE Aruba).
        all.flatMap((t)=>PacketWalk.vendorsOf(t.id)).find((name)=>/\s/.test(name)&&name.toLowerCase().split(/\s+/).includes(v));
    },
    techs: () => [...techs.values()],
    layout: {clos, fabric},
    topology,
  };
})();

if (typeof globalThis!=="undefined") globalThis.PacketWalk = PacketWalk;
if (typeof module!=="undefined") module.exports = PacketWalk;
