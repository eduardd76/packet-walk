"use strict";

const $ = (id) => document.getElementById(id);
// The active technology pack: ?tech=<id> in the URL, else the last one used, else the first registered.
const techKey="packetwalk.tech";
const tech=(()=>{
  let id=new URLSearchParams(location.search).get("tech");
  try { id??=localStorage.getItem(techKey); } catch { /* per-viewer convenience only */ }
  return PacketWalk.tech(id)??PacketWalk.techs()[0];
})();
try { localStorage.setItem(techKey,tech.id); } catch { /* ignore */ }
const ui=tech.ui??{}, UC=tech.useCases;
const demo=tech.sample, validate=tech.validate;
const storageKey="packetwalk."+tech.id+".config";
const scene=createScene($("scene"),jump);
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

// The switch command for the current step, docked under the diagram so it stays visible while the packet moves.
const cliKey="packetwalk.cli";
let cliOn=true;
try { cliOn=localStorage.getItem(cliKey)!=="off"; } catch { /* Keep the default when storage is unavailable. */ }
function paintCheck(check) {
  $("cli-toggle").setAttribute("aria-pressed",String(cliOn));
  $("cli").hidden=!cliOn;
  $("cli").dataset.empty=String(!check);
  if (!check) { $("cli-on").textContent=""; $("cli-why").textContent="No switch command for this step."; return; }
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
  $("step-index").textContent="STEP "+(step+1)+" / "+run.steps.length+" · "+run.nodes[active.at].label.toUpperCase();
  $("step-title").textContent=active.title;
  $("step-description").textContent=active.detail;
  fillFacts("packet",ui.flowFacts?ui.flowFacts(run):[["Source",run.source.name],["Destination",run.destination.name]]);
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
    if(i===step) { button.setAttribute("aria-current","step"); const bar=button.parentElement; if (bar.scrollWidth>bar.clientWidth) bar.scrollLeft=button.offsetLeft-bar.offsetLeft-(bar.clientWidth-button.offsetWidth)/2; }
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
  for (const option of ui.options??[]) $("opt-"+option.key).checked=flow[option.key]??option.default;
  $("traffic").value=flow.traffic??$("traffic").options[0]?.value??"";
  if (flow.externalIp) $("external-ip").value=flow.externalIp;
  syncTraffic();
  run=tech.trace(configuration,index,flow);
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
    dstPort:$("port").valueAsNumber,srcPort:$("sport").valueAsNumber,unavailableSpine:$("unavailable").value||undefined,
    traffic:$("traffic").value,externalIp:$("external-ip").value.trim(),
    ...Object.fromEntries((ui.options??[]).map(({key})=>[key,$("opt-"+key).checked]))};
}

// Some traffic types (ARP) have no L4 protocol or port, so those inputs do not apply.
function syncTraffic() {
  $("external-field").hidden=$("source").value!=="ext"&&$("destination").value!=="ext";
  const isArp=(ui.noPorts??[]).includes($("traffic").value);
  $("protocol").disabled=isArp;
  $("port").disabled=isArp;
  $("sport").disabled=isArp;
}
for (const id of ["traffic","source","destination"]) $(id).addEventListener("change",syncTraffic);

function updateConfiguration(cfg,validated) {
  const prev=run&&currentFlow();
  configuration=cfg;
  index=validated;
  const summary=ui.summary?.(cfg,index)??{title:tech.name,cards:[]};
  $("tenant").textContent=summary.title;
  $("applications").replaceChildren(...summary.cards.map((item)=>{
    const card=document.createElement("article"), title=document.createElement("h3"), info=document.createElement("p");
    title.textContent=item.title;
    info.textContent=item.info;
    card.append(title,info);
    return card;
  }));
  const choices=ui.endpoints(cfg,index);
  const known=(id)=>choices.some(([value])=>value===id);
  const source=known(prev?.source)?prev.source:choices[0][0];
  const destination=known(prev?.destination)&&prev.destination!==source?prev.destination:
    choices.find(([id])=>id!==source)[0];
  fillSelect("source",choices,source);
  fillSelect("destination",choices,destination);
  $("unavailable-field").hidden=!ui.failable;
  if (ui.failable) fillSelect("unavailable",[["","None"],...ui.failable.choices(cfg)]);
  renderFocusTargets(cfg);
  renderPack();
  selectFlow({source,destination,protocol:prev?.protocol??"TCP",traffic:prev?.traffic,externalIp:prev?.externalIp,
    ...Object.fromEntries((ui.options??[]).map(({key})=>[key,prev?.[key]])),dstPort:
    Number.isInteger(prev?.dstPort)&&prev.dstPort>=1&&prev.dstPort<=65535?prev.dstPort:8443});
  const currentFocus=document.querySelector("[data-focus][aria-pressed=true]")?.dataset.focus??"fabric";
  focusCamera(currentFocus);
}

// Camera focus buttons: the whole view, then one per device the pack offers (leaves, for ACI).
function renderFocusTargets(cfg) {
  const current=document.querySelector("[data-focus][aria-pressed=true]")?.dataset.focus;
  const targets=[["fabric","Full fabric"],...(ui.focusTargets?.(cfg)??[])];
  $("view-switch").replaceChildren(...targets.map(([id,name])=>{
    const button=document.createElement("button");
    button.dataset.focus=id;
    button.textContent=name;
    button.setAttribute("aria-pressed",String(id===(targets.some(([t])=>t===current)?current:"fabric")));
    button.addEventListener("click",()=>focusCamera(id));
    return button;
  }));
}

function focusCamera(target) {
  scene.focus(target);
  $("view-label").textContent=target==="fabric"?ui.viewLabel??"FABRIC":run.nodes[target].label.toUpperCase()+" · CHASSIS";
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
  if (!(ui.noPorts??[]).includes(flow.traffic)&&[flow.srcPort,flow.dstPort].some((p)=>!Number.isInteger(p)||p<1||p>65535)) {
    $("flow-error").textContent="Ports must be whole numbers from 1 to 65535.";
    return;
  }
  const problem=ui.checkFlow?.(flow);
  if (problem) { $("flow-error").textContent=problem; return; }
  if (flow.source==="ext"||flow.destination==="ext") {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(flow.externalIp)||flow.externalIp.split(".").some((n)=>Number(n)>255)) {
      $("flow-error").textContent="Enter an IPv4 address outside the fabric, for example 198.19.99.10."; return;
    }
  }
  selectFlow(flow);
});
// ---- Use-case packs (definitions and pure helpers live in packs.js) ----
const packKey="packetwalk."+tech.id+".usecase";
let currentPack=UC.packs[0];
try { currentPack=UC.packs.find((p)=>p.id===localStorage.getItem(packKey))??currentPack; } catch { /* per-viewer convenience only */ }

const endpointName=(id,flow)=>id==="ext"?"External "+flow.externalIp:UC.find(configuration,"endpoints",id)?.name??id;
function runPreset(preset) { selectFlow(UC.resolveFlow(preset,configuration),preset.id); }
function firstPreset() { return currentPack.presets.find((p)=>UC.available(p,configuration)); }

// ---- Use-case navigator: every use case visible, grouped; the active one opens in place ----
const groups=[...new Set(UC.packs.map((p)=>p.group))];
const outcomeWord={deliver:"delivered",deny:"dropped",unreachable:"no path",unsupported:"not modeled"};
function buildUseCases() {
  $("uc-count").textContent="· "+UC.packs.length;
  $("uc-list").replaceChildren(...groups.map((group,g)=>{
    const section=document.createElement("div"), heading=document.createElement("h3"), list=document.createElement("ul");
    section.className="uc-group"; heading.className="uc-group-name"; heading.id="ucg-"+g; heading.textContent=group;
    list.setAttribute("aria-labelledby",heading.id);
    list.append(...UC.packs.filter((p)=>p.group===group).map((pack)=>{
      const item=document.createElement("li"), button=document.createElement("button"), title=document.createElement("span"), count=document.createElement("span"), sr=document.createElement("span");
      item.className="uc-item"; button.type="button"; button.className="uc"; button.dataset.pack=pack.id;
      title.className="uc-title"; title.textContent=pack.title;
      count.className="uc-n"; count.textContent=String(pack.presets.length);
      sr.className="sr-only"; sr.textContent=" traces";
      count.append(sr); button.append(title,count);
      button.addEventListener("click",()=>choosePack(pack.id));
      item.append(button);
      return item;
    }));
    section.append(heading,list);
    return section;
  }));
}
function setCollapsed(collapsed) {
  $("uc-list").dataset.collapsed=String(collapsed);
  $("uc-toggle").setAttribute("aria-expanded",String(!collapsed));
}
const phone=matchMedia("(max-width:710px)");
function choosePack(id) {
  if (id!==currentPack.id) {
    currentPack=UC.packs.find((p)=>p.id===id);
    try { localStorage.setItem(packKey,currentPack.id); } catch { /* ignore */ }
    renderPack();
    const preset=firstPreset();
    if (preset) runPreset(preset);
  }
  setCollapsed(true);
  if (phone.matches) $("uc-toggle").focus();  // the pressed row is now hidden
  else document.querySelector(".uc-item.active")?.scrollIntoView({block:"nearest"});
}
// One trace row: outcome marker (shape, not only colour), label, outcome word. The outcome is traced
// on the active config, so it follows a learner's mapped values.
function presetButton(preset) {
  const button=document.createElement("button"), mark=document.createElement("span"), label=document.createElement("span"), out=document.createElement("span");
  const ok=UC.available(preset,configuration);
  button.type="button"; button.className="trace"; button.dataset.example=preset.id; button.disabled=!ok;
  button.setAttribute("aria-pressed","false");
  mark.className="trace-mark"; mark.setAttribute("aria-hidden","true");
  label.className="trace-label"; out.className="trace-out";
  if (ok) {
    const flow=UC.resolveFlow(preset,configuration);
    let outcome="unsupported";
    try { outcome=tech.trace(configuration,index,flow).outcome; } catch { /* shown as not modeled */ }
    button.dataset.outcome=outcome;
    label.textContent=UC.label(preset,configuration).replace(/ \(dropped\)$/,"").replace(/, dropped\)$/,")");
    out.textContent=outcomeWord[outcome]??outcome;
    button.title=endpointName(flow.source,flow)+" → "+endpointName(flow.destination,flow)+((ui.noPorts??[]).includes(flow.traffic)?" · "+flow.traffic.toUpperCase():" · "+flow.protocol+"/"+flow.dstPort);
  } else {
    button.dataset.outcome="na";
    label.textContent=preset.label.replace(/ ?\{protocol\}\/\{port\}/,"");
    out.textContent="unavailable";
    button.title="Not available: this trace needs objects that are missing from your configuration.";
  }
  button.append(mark,label,out);
  button.addEventListener("click",()=>runPreset(preset));
  return button;
}
function renderPack() {
  document.querySelectorAll(".uc").forEach((b)=>{
    const on=b.dataset.pack===currentPack.id;
    if (on) b.setAttribute("aria-current","true"); else b.removeAttribute("aria-current");
    b.parentElement.classList.toggle("active",on);
  });
  document.querySelectorAll(".uc-group").forEach((g)=>g.classList.toggle("active",Boolean(g.querySelector("[aria-current]"))));
  document.querySelector(".uc-item.active").append($("examples"));
  $("uc-current").textContent=currentPack.title;
  $("uc-where").textContent=currentPack.group+" · "+(UC.packs.indexOf(currentPack)+1)+" of "+UC.packs.length;
  $("pack-summary").textContent=currentPack.summary;
  $("pack-summary").dataset.full="false";
  $("pack-more").setAttribute("aria-expanded","false");
  $("pack-more").textContent="More";
  requestAnimationFrame(()=>{ const s=$("pack-summary"); $("pack-more").hidden=s.scrollHeight<=s.clientHeight+1; });
  $("pack-presets").replaceChildren(...currentPack.presets.map(presetButton));
  $("pack-commands").replaceChildren(...currentPack.verify.map((command)=>{
    const item=document.createElement("li"), code=document.createElement("code");
    code.textContent=UC.resolve(command,configuration);
    item.append(code);
    return item;
  }));
  $("pack-verify").querySelector("summary").textContent="Verify on switches ("+currentPack.verify.length+")";
  requestAnimationFrame(markMore);
}
buildUseCases();
// Fade the bottom of the use-case list only while more is hidden below.
const markMore=()=>{ const el=document.querySelector(".uc-scroll"); el.dataset.more=String(el.scrollTop+el.clientHeight<el.scrollHeight-2); };
document.querySelector(".uc-scroll").addEventListener("scroll",markMore,{passive:true});
addEventListener("resize",markMore);
$("pack-verify").addEventListener("toggle",markMore);
$("uc-toggle").addEventListener("click",()=>setCollapsed($("uc-toggle").getAttribute("aria-expanded")==="true"));
$("uc-list").addEventListener("keydown",(e)=>{ if (e.key==="Escape"&&phone.matches) { setCollapsed(true); $("uc-toggle").focus(); } });
$("pack-more").addEventListener("click",()=>{
  const full=$("pack-summary").dataset.full!=="true";
  $("pack-summary").dataset.full=String(full);
  $("pack-more").setAttribute("aria-expanded",String(full));
  $("pack-more").textContent=full?"Less":"More";
  markMore();
});

// "Map to your lab": a form with only the objects the current pack uses, prefilled from a config.
function fieldControl(field,type,id,value) {
  let control;
  if (field.type==="bool") {
    control=document.createElement("input");
    control.type="checkbox";
    control.checked=(value??field.default)===true;
  } else if (field.type==="enum"||field.type==="ref") {
    control=document.createElement("select");
    const options=field.type==="ref"?ui.choices(field.of,configuration):field.options.map((o)=>[o,o]);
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
  $("mapper-fields").replaceChildren(...UC.entitiesFor(currentPack,configuration).map(({type,id})=>{
    const item=UC.find(configuration,type,id), from=UC.find(values,type,id)??item;
    const fieldset=document.createElement("fieldset"), legend=document.createElement("legend");
    legend.textContent=UC.typeLabels[type]+" · "+item.name;
    fieldset.append(legend,...UC.schema[type].map((field)=>fieldControl(field,type,id,from[field.key])));
    return fieldset;
  }));
}
$("map-pack").onclick=()=>{
  $("mapper-title").textContent="Map “"+currentPack.title+"” to your lab";
  $("mapper-intro").textContent=ui.mapperIntro??"Replace the sample values with your own. Only the objects this use case uses are listed.";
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
    const next=UC.applyValues(configuration,values);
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
  link.download="packet-walk-"+tech.id+".json";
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

// ---- Static, per-technology page content ----
function renderTechChrome() {
  document.title="Packet Walk · "+tech.name;
  $("tech-name").textContent=tech.name;
  $("title").replaceChildren(ui.title??tech.title??tech.name,Object.assign(document.createElement("span"),{textContent:"."}));
  $("title").title=ui.tagline??"";
  $("editor-intro").textContent=ui.editorIntro??"Import a JSON file or edit it below. Valid configurations are saved in this browser.";
  fillSelect("traffic",ui.traffic??[["unicast","IP unicast"]]);
  $("unavailable-label").textContent=ui.failable?.label??"Unavailable device";
  $("flow-options").replaceChildren(...(ui.options??[]).map((option)=>{
    const label=document.createElement("label"), input=document.createElement("input");
    label.className="check";
    label.title=option.title??"";
    input.type="checkbox";
    input.id="opt-"+option.key;
    input.checked=option.default!==false;
    label.append(input,option.label);
    return label;
  }));
  const notes=(ui.notes??[]).map((text)=>Object.assign(document.createElement("p"),{textContent:text}));
  const links=document.createElement("p");
  (ui.links??[]).forEach(([text,url],i)=>{
    if (i) links.append(" · ");
    links.append(Object.assign(document.createElement("a"),{href:url,textContent:text}));
  });
  $("notes").replaceChildren(...notes,...(ui.links?.length?[links]:[]));
  $("model-notes").hidden=!notes.length;
  // Technology picker, shown only when more than one pack is loaded.
  const all=PacketWalk.techs();
  $("tech-picker").hidden=all.length<2;
  fillSelect("tech",all.map(({id,name})=>[id,name]),tech.id);
  $("tech").onchange=()=>{ location.search="?tech="+encodeURIComponent($("tech").value); };
}
renderTechChrome();

let initial=demo;
try {
  // Read the current key, then the pack's pre-rename key once, so saved labs survive upgrades.
  const saved=JSON.parse(localStorage.getItem(storageKey)??(tech.legacyStorageKey&&localStorage.getItem(tech.legacyStorageKey)));
  if(saved) { validate(saved); initial=saved; }
} catch { /* Fall back to the sample if stored data is unavailable or invalid. */ }
updateConfiguration(initial,validate(initial));
const startPreset=firstPreset();
if(startPreset) runPreset(startPreset);
requestAnimationFrame(draw);
