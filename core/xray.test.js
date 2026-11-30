"use strict";
const test=require("node:test"), assert=require("node:assert/strict");
const X=require("./xray.js");

const L=(id,fields,extra={})=>({id,name:id.toUpperCase(),group:"Original packet",fields,...extra});
const ip=L("ip",[["src","10.0.0.1"],["dst","10.0.0.2"]]);
const l4=L("l4",[["ports","51000 → 443"]]);
const ids=(rows)=>rows.map((r)=>r.id+":"+r.state);

test("first step without a previous stack: every layer is unchanged", () => {
  const rows=X.diff(undefined,[ip]);
  assert.deepEqual(ids(rows),["ip:same"]);
  assert.ok(rows[0].fields.every((f)=>f.state==="same"&&f.old===undefined));
});

test("encapsulation: outer layers are added in front, in order", () => {
  const outer=L("outer-ip",[["src","1.1.1.1"],["dst","2.2.2.2"]],{group:"Overlay"}), udp=L("outer-udp",[["dst port","4789"]],{group:"Overlay"});
  assert.deepEqual(ids(X.diff([ip,l4],[outer,udp,ip,l4])),["outer-ip:added","outer-udp:added","ip:same","l4:same"]);
  assert.equal(X.summary(X.diff([ip,l4],[outer,udp,ip,l4])),"Added OUTER-IP, OUTER-UDP");
});

test("a removed layer stays as a ghost where it was", () => {
  const eth=L("eth",[["src","a"],["dst","b"]]), tag=L("dot1q",[["VLAN","10"]]);
  const rows=X.diff([eth,tag,ip],[eth,ip]);
  assert.deepEqual(ids(rows),["eth:same","dot1q:removed","ip:same"]);
  assert.equal(X.summary(rows),"Removed DOT1Q");
  assert.deepEqual(ids(X.diff([tag,ip],[ip])),["dot1q:removed","ip:same"]);
});

test("a changed field keeps its old value", () => {
  const before=L("eth",[["src","0200.0000.0010"],["dst","b"]]), after=L("eth",[["src","BD gateway MAC"],["dst","b"]],{desc:["src"]});
  const [row]=X.diff([before],[after]);
  assert.equal(row.state,"changed");
  assert.deepEqual(row.fields[0],{key:"src",value:"BD gateway MAC",old:"0200.0000.0010",state:"changed",read:false,approx:false,desc:true});
  assert.equal(row.fields[1].state,"same");
  assert.equal(X.summary([row]),"Changed ETH src");
});

test("read, approx and desc flags are carried per field", () => {
  const esp=L("esp",[["label","1002"]],{approx:["label"],enc:true});
  const rows=X.diff([esp,ip],[esp,{...ip,read:["dst"]}]);
  assert.equal(rows[0].fields[0].approx,true);
  assert.equal(rows[0].enc,true);
  assert.deepEqual(rows[1].fields.map((f)=>f.read),[false,true]);
  assert.equal(X.summary(rows),"");
});

test("depth counts the layers", () => {
  assert.equal(X.depth([ip,l4]),2);
  assert.equal(X.depth(undefined),0);
});

test("walk: applies each step's change, copies the stack per step and marks reads", () => {
  const steps=[{id:"in"},{id:"encap"},{id:"out"}];
  const outer=L("outer-ip",[["dst","2.2.2.2"]],{group:"Overlay"});
  const arrival=X.walk(steps,[ip],(s,stack)=>s.id==="encap"?{stack:[outer,...stack],read:{"outer-ip":["dst"]}}:s.id==="in"?{read:{ip:["dst","nope"]}}:{});
  assert.deepEqual(arrival.map((l)=>l.id),["ip"]);
  assert.deepEqual(steps[0].packet[0].read,["dst"],"unknown keys are ignored");
  assert.deepEqual(steps[1].packet.map((l)=>l.id),["outer-ip","ip"]);
  assert.deepEqual(steps[1].packet[0].read,["dst"]);
  assert.equal(steps[2].packet[0].read,undefined,"reads do not leak into the next step");
  steps[1].packet[1].fields[0][1]="changed";
  assert.equal(steps[2].packet[1].fields[0][1],"10.0.0.1","each step owns its copy");
});

test("a field that is new in an existing layer is added, and the layer counts as changed", () => {
  const req=L("arp",[["op","request"],["target","10.0.0.1"]]), rep=L("arp",[["op","reply"],["sender","10.0.0.1"]]);
  const [row]=X.diff([req],[rep]);
  assert.equal(row.state,"changed");
  assert.deepEqual(row.fields.map((f)=>f.key+":"+f.state),["op:changed","sender:added"]);
});
