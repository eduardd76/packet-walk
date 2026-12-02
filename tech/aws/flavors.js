"use strict";
// AWS flavors: Hybrid (DX · VPN · TGW), and later Inside the VPC, Multi-VPC and Load balancers · endpoints. Each walk lives in its own file and
// registers here: its trace, its extra validation, its use cases, schema and notes. All flavors share one lab.
//   AwsFlavors.add({id, label, title, tagline?, trace(cfg,index,flow), validate?(cfg,index), packs:[useCase],
//     schema?, typeLabels?, available?, resolveFlow?, entitiesFor?, notes:[text], options?, failable?, flowFacts?, endpoints?})
const AwsFlavors = (() => {
  const list=[];
  return {
    add(flavor) {
      if (!flavor?.id||typeof flavor.trace!=="function") throw new Error("An AWS flavor needs an id and a trace function.");
      if (list.some(({id})=>id===flavor.id)) throw new Error("AWS flavor "+flavor.id+" is registered twice.");
      list.push(flavor);
      return flavor;
    },
    get:(id)=>list.find((f)=>f.id===id),
    list:()=>[...list],
  };
})();

if (typeof module!=="undefined") module.exports=AwsFlavors;
