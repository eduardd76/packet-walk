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
  // Two-tier Clos (leaf/spine): leaves in a row in front, spines in a row behind and above.
  // Spacing fits the leaf chassis drawn by core/scene.js; the scene scales the whole view to fit.
  function clos(leafIds, spineIds) {
    const row = (ids, gap, y, z) => Object.fromEntries(ids.map((id, i) => [id, [(i-(ids.length-1)/2)*gap, y, z]]));
    return {...row(leafIds, 9.6, .6, .1), ...row(spineIds, 6.6, 3.1, -2.9)};
  }

  // ---- Use-case kit: the generic half of a pack's useCases API ----
  // A pack supplies what is technology-specific (schema, typeLabels, packs, resolveFlow, available,
  // entitiesFor); the kit adds find, label, applyValues (mapping form → config), and resolve
  // ({type.id.key} and {topLevelKey} placeholders in verify commands).
  function useCaseKit(spec) {
    const {schema,typeLabels,resolveFlow}=spec;
    const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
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
  };

  return {
    registerTech,
    useCaseKit,
    net,
    tech: (id) => techs.get(id),
    techs: () => [...techs.values()],
    layout: {clos},
  };
})();

if (typeof globalThis!=="undefined") globalThis.PacketWalk = PacketWalk;
if (typeof module!=="undefined") module.exports = PacketWalk;
