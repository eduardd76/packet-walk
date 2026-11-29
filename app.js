"use strict";

const $ = (id) => document.getElementById(id);
const {demo,validate}=TwinConfig;
const storageKey="vexpertai.aci-twin.v1";
const scene=createAciScene($("scene"),jump);
const reducedMotion=matchMedia("(prefers-reduced-motion: reduce)");
const duration=5200;
let configuration, index, run;
let step=0, phase=0, revision=0, lastTime=0;
let playing=false;

function fillFacts(id,facts) {
  $(id).replaceChildren(...facts.flatMap(([key,value])=>{
    const term=document.createElement("dt"), detail=document.createElement("dd");
    term.textContent=key;
    detail.textContent=value;
    return [term,detail];
  }));
}

// The switch command for the current step, shown on the diagram so it stays visible while the packet moves.
const cliKey="vexpertai.aci-twin.cli";
let cliOn=true;
try { cliOn=localStorage.getItem(cliKey)!=="off"; } catch { /* Keep the default when storage is unavailable. */ }
function paintCheck(check) {
  $("cli-toggle").setAttribute("aria-pressed",String(cliOn));
  $("cli").hidden=!cliOn||!check;
  if (!check) return;
  $("cli-on").textContent=check.on;
  $("cli-cmd").textContent=check.cmd;
  const note=document.createElement("span");
  note.className="approx";
  note.textContent=check.approx?" Syntax varies by release.":"";
  $("cli-why").replaceChildren(check.why,note);
}
$("cli-toggle").addEventListener("click",()=>{
  cliOn=!cliOn;
  try { localStorage.setItem(cliKey,cliOn?"on":"off"); } catch { /* Not persisted. */ }
  paintCheck(run?.steps[step]?.check);
});
$("cli-copy").addEventListener("click",async()=>{
  try { await navigator.clipboard.writeText($("cli-cmd").textContent); $("cli-copy").textContent="Copied"; }
  catch { $("cli-copy").textContent="Select ↑"; }
  setTimeout(()=>{$("cli-copy").textContent="Copy";},1200);
});

function paintInspector() {
  const active=run.steps[step];
  const {source,destination,protocol,dstPort}=run;
  $("step-index").textContent="STEP "+(step+1)+" / "+run.steps.length+" · "+run.nodes[active.at].label.toUpperCase();
  $("step-title").textContent=active.title;
  $("step-description").textContent=active.detail;
  fillFacts("packet",[["Source",source.ip+" · "+source.epg.name],["Destination",destination.ip+" · "+destination.epg.name],
    run.traffic==="arp"?["Packet","ARP request · who has "+run.arpTarget+"?"]:["Protocol",protocol+" "+run.srcPort+" → "+dstPort]]);
  fillFacts("facts",active.facts);
  paintCheck(active.check);
  const policy=run.steps.findIndex(({id})=>id==="policy");
  const result=active.id==="deliver"?run.deliverText??"Delivered to "+run.host:
    active.id==="stop"?run.stopText??(run.outcome==="unsupported"?"Unsupported path":"No fabric path"):
    run.outcome==="deny"&&step===policy?"Dropped on "+run.nodes[active.at].label:
    policy>=0&&step>=policy?"Permitted":"Evaluating flow";
  $("result").textContent=result;
  $("result").style.color=active.id==="stop"||run.outcome==="deny"&&step===policy?"#ff9b92":"";
  $("play").textContent=playing?"Ⅱ Pause":"▷ Play";
  $("previous").disabled=step===0;
  $("next").disabled=step===run.steps.length-1;
  document.querySelectorAll("[data-step]").forEach((button)=>{
    const i=Number(button.dataset.step);
    button.classList.toggle("done",i<step);
    if(i===step) button.setAttribute("aria-current","step");
    else button.removeAttribute("aria-current");
  });
}

function jump(value) {
  step=Math.max(0,Math.min(run.steps.length-1,value));
  phase=0;
  playing=false;
  paintInspector();
}

function fillSelect(id,items,selected) {
  const select=$(id);
  select.replaceChildren(...items.map(([value,label])=>new Option(label,value)));
  if(items.some(([value])=>value===selected)) select.value=selected;
}

function selectFlow(flow, example=null) {
  $("source").value=flow.source;
  $("destination").value=flow.destination;
  $("protocol").value=flow.protocol;
  $("port").value=flow.dstPort;
  $("sport").value=flow.srcPort??51000;
  $("unavailable").value=flow.unavailableSpine??"";
  $("learned").checked=flow.learned!==false;
  $("traffic").value=flow.traffic==="arp"?"arp":"unicast";
  if (flow.externalIp) $("external-ip").value=flow.externalIp;
  syncTraffic();
  run=AciLab.trace(configuration,index,flow);
  run.revision=++revision;
  $("flow-error").textContent="";
  document.querySelectorAll("[data-example]").forEach((button)=>
    button.setAttribute("aria-pressed",String(button.dataset.example===example)));
  $("stages").replaceChildren(...run.steps.map((stage,i)=>{
    const button=document.createElement("button");
    button.type="button";
    button.dataset.step=i;
    button.textContent=stage.label;
    button.title=run.nodes[stage.at].label+" · "+stage.title;
    button.setAttribute("aria-label",button.title);
    button.addEventListener("click",()=>jump(i));
    return button;
  }));
  jump(0);
}

function currentFlow() {
  return {source:$("source").value,destination:$("destination").value,protocol:$("protocol").value,
    dstPort:$("port").valueAsNumber,srcPort:$("sport").valueAsNumber,unavailableSpine:$("unavailable").value||undefined,learned:$("learned").checked,
    traffic:$("traffic").value,externalIp:$("external-ip").value.trim()};
}

// An ARP request has no L4 protocol or port, so those inputs do not apply.
function syncTraffic() {
  $("external-field").hidden=$("source").value!=="ext"&&$("destination").value!=="ext";
  const isArp=$("traffic").value==="arp";
  $("protocol").disabled=isArp;
  $("port").disabled=isArp;
  $("sport").disabled=isArp;
}
for (const id of ["traffic","source","destination"]) $(id).addEventListener("change",syncTraffic);

function updateConfiguration(cfg,validated) {
  const prev=run&&currentFlow();
  configuration=cfg;
  index=validated;
  $("tenant").textContent=cfg.tenant+" · "+cfg.apps.length+(cfg.apps.length===1?" application":" applications");
  $("applications").replaceChildren(...cfg.apps.map((app)=>{
    const epgs=cfg.epgs.filter((e)=>e.app===app.id);
    const card=document.createElement("article"), title=document.createElement("h3"), info=document.createElement("p");
    title.textContent=app.name;
    info.textContent=epgs.map((epg)=>epg.name+" · "+index.bds.get(epg.bd).name).join(" / ")||"No endpoint groups";
    card.append(title,info);
    return card;
  }));
  const endpoints=cfg.endpoints.map((ep)=>[ep.id,ep.name+" · "+ep.ip+" ("+index.leaves.get(ep.leaf).name+")"]);
  const known=(id)=>index.endpoints.has(id)||(id==="ext"&&cfg.l3outs?.length>0);
  const source=known(prev?.source)?prev.source:endpoints[0][0];
  const destination=known(prev?.destination)&&prev.destination!==source?prev.destination:
    endpoints.find(([id])=>id!==source)[0];
  // Outside addresses are reachable only through an L3Out, so offer them only when one exists.
  const choices=cfg.l3outs?.length?[...endpoints,["ext","Outside the fabric (via L3Out)…"]]:endpoints;
  fillSelect("source",choices,source);
  fillSelect("destination",choices,destination);
  fillSelect("unavailable",[["","None"],...cfg.spines.map(({id,name})=>[id,name])]);
  for(const leaf of cfg.leaves) document.querySelector('[data-focus="'+leaf.id+'"]').textContent=leaf.name;
  renderPack();
  selectFlow({source,destination,protocol:prev?.protocol??"TCP",traffic:prev?.traffic,learned:prev?.learned,externalIp:prev?.externalIp,dstPort:
    Number.isInteger(prev?.dstPort)&&prev.dstPort>=1&&prev.dstPort<=65535?prev.dstPort:8443});
  const currentFocus=document.querySelector("[data-focus][aria-pressed=true]").dataset.focus;
  focusCamera(currentFocus);
}

function focusCamera(target) {
  scene.focus(target);
  $("view-label").textContent=target==="fabric"?"SINGLE-POD FABRIC":run.nodes[target].label.toUpperCase()+" · CHASSIS";
  document.querySelectorAll("[data-focus]").forEach((item)=>
    item.setAttribute("aria-pressed",String(item.dataset.focus===target)));
}

$("flow").addEventListener("submit",(event)=>{
  event.preventDefault();
  const flow=currentFlow();
  if (flow.source===flow.destination) {
    $("flow-error").textContent="Select two different endpoints.";
    return;
  }
  if (flow.traffic!=="arp"&&[flow.srcPort,flow.dstPort].some((p)=>!Number.isInteger(p)||p<1||p>65535)) {
    $("flow-error").textContent="Ports must be whole numbers from 1 to 65535.";
    return;
  }
  if (flow.source==="ext"||flow.destination==="ext") {
    if (flow.traffic==="arp") { $("flow-error").textContent="ARP stays inside one subnet. Choose IP unicast for traffic through an L3Out."; return; }
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(flow.externalIp)||flow.externalIp.split(".").some((n)=>Number(n)>255)) {
      $("flow-error").textContent="Enter an IPv4 address outside the fabric, for example 198.19.99.10."; return;
    }
  }
  selectFlow(flow);
});
// ---- Use-case packs (definitions and pure helpers live in packs.js) ----
const packKey="vexpertai.aci-twin.pack";
let currentPack=TwinPacks.packs[0];
try { currentPack=TwinPacks.packs.find((p)=>p.id===localStorage.getItem(packKey))??currentPack; } catch { /* per-viewer convenience only */ }

const groups=[...new Set(TwinPacks.packs.map((p)=>p.group))];
$("pack").replaceChildren(...groups.map((group)=>{
  const optgroup=document.createElement("optgroup");
  optgroup.label=group;
  optgroup.append(...TwinPacks.packs.filter((p)=>p.group===group).map((p)=>new Option(p.title,p.id)));
  return optgroup;
}));

const endpointName=(id,flow)=>id==="ext"?"External "+flow.externalIp:TwinPacks.find(configuration,"endpoints",id)?.name??id;
function runPreset(preset) { selectFlow(TwinPacks.resolveFlow(preset,configuration),preset.id); }
function firstPreset() { return currentPack.presets.find((p)=>TwinPacks.available(p,configuration)); }

function renderPack() {
  $("pack").value=currentPack.id;
  $("pack-summary").textContent=currentPack.summary;
  $("pack-presets").replaceChildren(...currentPack.presets.map((preset)=>{
    const button=document.createElement("button"), ok=TwinPacks.available(preset,configuration);
    button.type="button";
    button.dataset.example=preset.id;
    button.disabled=!ok;
    if (ok) {
      const flow=TwinPacks.resolveFlow(preset,configuration);
      button.textContent=TwinPacks.label(preset,configuration);
      button.title=endpointName(flow.source,flow)+" → "+endpointName(flow.destination,flow)+(flow.traffic==="arp"?" · ARP":" · "+flow.protocol+"/"+flow.dstPort);
    } else {
      button.textContent=preset.label.replace(/ ?\{protocol\}\/\{port\}/,"");
      button.title="Not available: this trace needs objects that are missing from your configuration.";
    }
    button.addEventListener("click",()=>runPreset(preset));
    return button;
  }));
  $("pack-commands").replaceChildren(...currentPack.verify.map((command)=>{
    const item=document.createElement("li"), code=document.createElement("code");
    code.textContent=TwinPacks.resolve(command,configuration);
    item.append(code);
    return item;
  }));
}
$("pack").addEventListener("change",()=>{
  currentPack=TwinPacks.packs.find((p)=>p.id===$("pack").value);
  try { localStorage.setItem(packKey,currentPack.id); } catch { /* ignore */ }
  renderPack();
  const preset=firstPreset();
  if (preset) runPreset(preset);
});

// "Map to your lab": a form with only the objects the current pack uses, prefilled from a config.
function fieldControl(field,type,id,value) {
  let control;
  if (field.type==="bool") {
    control=document.createElement("input");
    control.type="checkbox";
    control.checked=(value??field.default)===true;
  } else if (field.type==="enum"||field.type==="leaf") {
    control=document.createElement("select");
    const options=field.type==="leaf"?configuration.leaves.map((l)=>[l.id,l.name]):field.options.map((o)=>[o,o]);
    if (field.optional) options.unshift(["","Default"]);
    control.append(...options.map(([v,label])=>new Option(label,v)));
    control.value=value??"";
  } else {
    control=document.createElement("input");
    control.type="text";
    control.spellcheck=false;
    if (field.type==="int"||field.type==="ports") control.inputMode="numeric";
    control.value=value===undefined?"":Array.isArray(value)?value.join(", "):String(value);
  }
  Object.assign(control.dataset,{type,id,key:field.key});
  const label=document.createElement("label");
  label.className=field.type==="bool"?"check":"";
  label.append(field.label,control);
  if (field.type==="bool") label.prepend(control);
  return label;
}
function fillMapper(values) {
  $("mapper-fields").replaceChildren(...TwinPacks.entitiesFor(currentPack,configuration).map(({type,id})=>{
    const item=TwinPacks.find(configuration,type,id), from=TwinPacks.find(values,type,id)??item;
    const fieldset=document.createElement("fieldset"), legend=document.createElement("legend");
    legend.textContent=TwinPacks.typeLabels[type]+" · "+item.name;
    fieldset.append(legend,...TwinPacks.schema[type].map((field)=>fieldControl(field,type,id,from[field.key])));
    return fieldset;
  }));
}
$("map-pack").onclick=()=>{
  $("mapper-title").textContent="Map “"+currentPack.title+"” to your lab";
  $("mapper-intro").textContent="Replace the sample values with your own: names, addresses, VLANs, VNIDs, pcTags and contract ports. "+
    "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working.";
  $("mapper-status").textContent="";
  fillMapper(configuration);
  $("mapper").showModal();
};
$("close-mapper").onclick=()=>$("mapper").close();
$("mapper-reset").onclick=()=>{
  fillMapper(demo);
  $("mapper-status").textContent="Sample values loaded. Validate and trace to use them.";
};
$("mapper-form").addEventListener("submit",(event)=>{
  event.preventDefault();
  const values=[...$("mapper-fields").querySelectorAll("[data-key]")].map((el)=>
    ({type:el.dataset.type,id:el.dataset.id,key:el.dataset.key,raw:el.type==="checkbox"?el.checked:el.value}));
  try {
    const next=TwinPacks.applyValues(configuration,values);
    updateConfiguration(next,validate(next));
    persist(next);
    $("mapper").close();
    const preset=firstPreset();
    if (preset) runPreset(preset);
  } catch(error) { $("mapper-status").textContent=error.message; }
});

function persist(cfg) {
  try { localStorage.setItem(storageKey,JSON.stringify(cfg)); return true; } catch { return false; }
}
document.querySelectorAll("[data-focus]").forEach((button)=>button.addEventListener("click",()=>focusCamera(button.dataset.focus)));
$("previous").onclick=()=>jump(step-1);
$("next").onclick=()=>jump(step+1);
$("restart").onclick=()=>jump(0);
$("reset-view").onclick=scene.reset;
$("play").onclick=()=>{
  if(step===run.steps.length-1) jump(0);
  playing=!playing;
  lastTime=performance.now();
  paintInspector();
};

const pretty=(obj)=>JSON.stringify(obj,null,2);
$("configure").onclick=()=>{
  $("configuration").value=pretty(configuration);
  $("config-status").textContent="";
  $("editor").showModal();
};
$("close-editor").onclick=()=>$("editor").close();
$("load-demo").onclick=()=>{
  $("configuration").value=pretty(demo);
  $("config-status").textContent="Sample loaded into the editor. Apply it to use it.";
};
$("import-config").onchange=async (event)=>{
  const file=event.target.files[0];
  if (!file) return;
  try {
    if(file.size>524288) throw new Error("Use a JSON file under 512 KB.");
    $("configuration").value=await file.text();
    $("config-status").textContent="File loaded into the editor. Validate and apply to use it.";
  } catch(error) { $("config-status").textContent=error.message; }
  finally { event.target.value=""; }
};
$("export-config").onclick=()=>{
  const url=URL.createObjectURL(new Blob([pretty(configuration)],{type:"application/json"}));
  const link=document.createElement("a");
  link.href=url;
  link.download="aci-twin.json";
  link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
};
$("apply-config").onclick=()=>{
  const content=$("configuration").value;
  try {
    if(content.length>524288) throw new Error("Use a configuration under 512 KB.");
    const cfg=JSON.parse(content);
    const validated=validate(cfg);
    updateConfiguration(cfg,validated);
    $("config-status").textContent=persist(cfg)?"Configuration applied and saved in this browser.":
      "Configuration applied for this session. Browser storage is unavailable. Export the current JSON to keep it.";
  } catch(error) { $("config-status").textContent=error.message; }
};

function draw(now) {
  requestAnimationFrame(draw);
  if (playing) {
    phase+=Math.max(0,now-lastTime)/duration;
    if(phase>=1) {
      const completed=Math.floor(phase);
      if(step+completed<run.steps.length) { step+=completed; phase-=completed; }
      else { step=run.steps.length-1; phase=1; playing=false; }
      paintInspector();
    }
  }
  lastTime=now;
  scene.draw(run,step,reducedMotion.matches||(!playing&&phase===0)?.65:phase);
}

let initial=demo;
try {
  const saved=JSON.parse(localStorage.getItem(storageKey));
  if(saved) { validate(saved); initial=saved; }
} catch { /* Fall back to the sample if stored data is unavailable or invalid. */ }
updateConfiguration(initial,validate(initial));
const startPreset=firstPreset();
if(startPreset) runPreset(startPreset);
requestAnimationFrame(draw);
