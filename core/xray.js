"use strict";
// Packet x-ray: compares the header stacks of two consecutive steps. Technology-neutral: a pack's trace gives
// run.packet (the packet as it arrives) and step.packet (the stack after each step), outermost layer first.
const PacketXray = (() => {
  const row=(layer,state,prev)=>{
    const before=new Map(prev?.fields??[]);
    const fields=layer.fields.map(([key,value])=>{
      const had=before.has(key), old=before.get(key);
      const fieldState=state==="added"||state==="removed"?state:!prev?"same":!had?"added":old===value?"same":"changed";
      return {key,value,...(fieldState==="changed"?{old}:{}),state:fieldState,read:state!=="removed"&&(layer.read??[]).includes(key),
        approx:(layer.approx??[]).includes(key),desc:(layer.desc??[]).includes(key)};
    });
    return {id:layer.id,name:layer.name,group:layer.group,enc:Boolean(layer.enc),
      state:state==="same"&&fields.some((f)=>f.state==="changed"||f.state==="added")?"changed":state,fields};
  };
  // Rows in wire order: the current stack, with layers that were removed this step left where they were.
  function diff(prev,cur) {
    const was=new Map((prev??[]).map((l)=>[l.id,l])), now=new Set(cur.map((l)=>l.id));
    const rows=cur.map((l)=>row(l,prev&&!was.has(l.id)?"added":"same",was.get(l.id)));
    (prev??[]).forEach((l,i)=>{
      if (now.has(l.id)) return;
      const anchor=prev.slice(0,i).reverse().find((p)=>now.has(p.id));
      const at=anchor?rows.findIndex((r)=>r.id===anchor.id)+1:0;
      rows.splice(at,0,row(l,"removed"));
    });
    return rows;
  }
  const depth=(stack)=>stack?.length??0;
  // For packs: walk the steps from the arrival stack. at(step, stack) returns {stack?, read?:{layerId:[keys]}};
  // each step gets its own copy in step.packet, with read set only for keys that exist. Returns the arrival stack.
  function walk(steps,arrival,at) {
    let stack=arrival;
    for (const s of steps) {
      const change=at(s,stack)??{};
      stack=change.stack??stack;
      s.packet=stack.map(({read:_,...l})=>{
        const read=(change.read?.[l.id]??[]).filter((k)=>l.fields.some(([f])=>f===k));
        return {...l,fields:l.fields.map((f)=>[...f]),...(read.length?{read}:{})};
      });
    }
    return arrival;
  }
  // One line for screen readers: what this step did to the packet.
  function summary(rows) {
    const names=(state)=>rows.filter((r)=>r.state===state).map((r)=>r.name);
    const changed=rows.filter((r)=>r.state==="changed").map((r)=>r.name+" "+r.fields.filter((f)=>f.state==="changed").map((f)=>f.key).join(", "));
    return [["Added",names("added")],["Removed",names("removed")],["Changed",changed]]
      .filter(([,list])=>list.length).map(([verb,list])=>verb+" "+list.join(", ")).join(" · ");
  }
  return {diff,depth,summary,walk};
})();

if (typeof module!=="undefined") module.exports=PacketXray;
