"use strict";
// A technology-neutral run with branches, for the core tests: R1 copies the packet twice; one copy goes on to "app"
// through R2, the second branches off R1's replicate step to R3 and is handed to a second receiver; a third copy
// (dropBranch) branches off replicate too and is dropped on R3, while the others are delivered.
const branchFixture=(() => {
  const node=(label,xyz,extra)=>({label,xyz,...extra});
  const layer=(ttl)=>[{id:"ip",name:"IPv4",group:"Packet",fields:[["TTL",String(ttl)]]}];
  return function branchFixture({dropBranch=false}={}) {
    const steps=[
      {id:"ingress",at:"r1",packet:layer(8)},{id:"replicate",at:"r1",badge:{text:"×"+(dropBranch?3:2)},packet:layer(7)},
      {id:"forward",at:"r2",hop:true,packet:layer(6)},{id:"deliver",at:"r2",packet:layer(6)},
      {id:"forward-2",at:"r3",from:"replicate",packet:layer(6)},{id:"deliver-2",at:"r3",to:"rcv-b",result:"Delivered to Receiver B",packet:layer(6)},
      ...dropBranch?[{id:"forward-3",at:"r3",from:"replicate",drop:true,result:"Copy dropped on R3",packet:layer(6)}]:[],
    ];
    return {
      outcome:"deliver",host:"Receiver A",packet:layer(8),
      nodes:{web:node("Source",[-6,0,2.2],{type:"Endpoint",port:"Gi1/0/1"}),r1:node("R1",[-4.8,.6,.1],{pipeline:true}),
        r2:node("R2",[0,.6,.1],{pipeline:true}),r3:node("R3",[4.8,.6,.1],{pipeline:true}),
        app:node("Receiver A",[0,0,2.2],{type:"Endpoint",port:"Gi1/0/2"}),"rcv-b":node("Receiver B",[4.8,0,2.2],{type:"Endpoint",port:"Gi1/0/3"})},
      links:[["web","r1"],["r1","r2"],["r1","r3"],["app","r2"],["rcv-b","r3"]],
      steps:steps.map((s)=>({label:s.id,title:s.id,detail:s.id,facts:[],...s})),
    };
  };
})();

if (typeof module!=="undefined") module.exports=branchFixture;
