"use strict";

const $ = (id) => document.getElementById(id);
// The active technology pack: ?tech=<id> in the URL, else the last one used, else the first registered.
const techKey="packetwalk.tech";
// Vendor first: ?vendor=<vendor or dialect> (else the last one used) picks the vendor, and the header lists only that
// vendor's technologies. A link to a technology the vendor lacks switches to the technology's own vendor; a vendor
// asked for without a technology opens that vendor's first one. A pack with dialects loads its variant for the vendor.
const vendorKey="packetwalk.vendor";
const {tech,vendor}=(()=>{
  const params=new URLSearchParams(location.search), read=(key)=>{ try { return localStorage.getItem(key); } catch { return null; } };
  const askedTech=PacketWalk.tech(params.get("tech"))?params.get("tech"):null;
  const askedVendor=PacketWalk.vendorOfDialect(params.get("vendor"));
  let id=askedTech??read(techKey);
  if (!PacketWalk.tech(id)) id=PacketWalk.techs()[0].id;
  let vendor=askedVendor??PacketWalk.vendorOfDialect(read(vendorKey));
  const here=PacketWalk.vendorsOf(id);
  if (here.length&&!here.includes(vendor)) {
    if (askedVendor&&!askedTech&&PacketWalk.techsFor(askedVendor).length) id=PacketWalk.techsFor(askedVendor)[0].id;
    else vendor=here[0];
  }
  // A technology with flavors (MPLS: L3VPN, SR-TE, …) opens ?flavor=<id>, else the last one used for it.
  const flavor=params.get("flavor")??read("packetwalk."+id+".flavor");
  return {tech:PacketWalk.tech(id,PacketWalk.dialectFor(id,vendor),flavor),vendor:vendor??PacketWalk.vendorsOf(id)[0]};
})();
try {
  localStorage.setItem(techKey,tech.id);
  if (vendor) localStorage.setItem(vendorKey,vendor);
  const askedFlavor=new URLSearchParams(location.search).get("flavor");
  if (tech.flavor&&(askedFlavor===null||askedFlavor===tech.flavor)) localStorage.setItem("packetwalk."+tech.id+".flavor",tech.flavor);
} catch { /* ignore */ }
const ui=tech.ui??{}, UC=tech.useCases;
const demo=tech.sample, validate=tech.validate;
const storageKey="packetwalk."+tech.id+".config";
const scene=createScene($("scene"),jump);
const reducedMotion=matchMedia("(prefers-reduced-motion: reduce)");
const duration=5200;
let configuration, index, run, baseRun;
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
  const leg=active.leg&&run.legs?.[active.leg-1]?.label?.split(" · ")[0];
  $("step-index").textContent="STEP "+(step+1)+" / "+run.steps.length+" · "+run.nodes[active.at].label.toUpperCase()+(leg?" · "+leg.toUpperCase():"");
  $("step-title").textContent=active.title;
  $("step-description").textContent=active.detail;
  fillFacts("packet",ui.flowFacts?ui.flowFacts(run):[["Source",run.source.name],["Destination",run.destination.name]]);
  fillFacts("facts",active.facts);
  paintCheck(active.check);
  // step.result: a branch's own result line (one copy of a replicated packet may die while others are delivered).
  const result=PacketWalk.resultLine(run,step);
  $("result").textContent=result.text;
  $("result").style.color=result.bad?"#ff9b92":"";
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

// ---- Packet x-ray: the header stack at the committed step, docked in the diagram (wide) or under it (narrow) ----
// Index -1 is the packet as it arrives. While playing, a step's stack lands when the dot reaches its block.
const xrayWide=matchMedia("(min-width:1100px)");
let xrayShown=null, xrayRun=-1;
const el=(tag,cls,text)=>{ const e=document.createElement(tag); if (cls) e.className=cls; if (text!==undefined) e.textContent=text; return e; };
const stackAt=(i)=>i<0?run.packet:run.steps[i]?.packet;
const glyph={added:"+",removed:"−",changed:"Δ",same:""};
function xrayLayer(row,sealed,fold) {
  const seg=el("div","xr-layer");
  seg.dataset.state=row.state;
  if (row.enc&&row.state!=="removed") seg.dataset.enc="true";
  if (sealed) seg.dataset.sealed="true";
  const head=el("div","xr-name");
  if (glyph[row.state]) { const g=el("span","xr-glyph",glyph[row.state]); g.setAttribute("aria-hidden","true"); head.append(g); }
  head.append(el("span","",row.name));
  if (row.enc&&row.state!=="removed") { const lock=el("span","xr-lock","🔒"); lock.setAttribute("aria-hidden","true"); head.append(lock,el("span","sr-only"," encrypts what follows")); }
  if (row.state!=="same") head.append(el("span","xr-tag",row.state));
  seg.append(head);
  for (const f of row.fields) {
    const line=el("div","xr-field");
    line.dataset.state=f.state;
    if (f.read) line.dataset.read="true";
    if (f.desc) line.dataset.desc="true";
    line.append(el("span","xr-key",f.key));
    const val=el("span","xr-val");
    if (f.old!==undefined) val.append(el("s","xr-old",f.old),el("span","xr-arrow"," → "));
    val.append(el("span","xr-now",f.value));
    if (f.approx) { const a=el("span","xr-approx","≈"); a.title="Illustrative value"; a.setAttribute("aria-hidden","true"); val.append(a,el("span","sr-only"," (illustrative)")); }
    if (f.read) { const r=el("span","xr-read","◉"); r.title="Read by this step"; r.setAttribute("aria-hidden","true"); val.prepend(r,el("span","sr-only","read: ")); }
    line.append(val);
    seg.append(line);
  }
  if (fold) seg.dataset.fold="true";
  return seg;
}
function paintXray(i,animate) {
  const box=$("xray"), stack=stackAt(i);
  box.hidden=!stack;
  if (!stack) { scene.inset(0); $("xray-live").textContent=""; return; }
  // A branch step is compared with the step its copy left from (step.from), not with the step drawn before it.
  const rows=PacketXray.diff(i<0?undefined:stackAt(PacketWalk.prior(run,i)),stack);
  const active=run.steps[i], at=active?run.nodes[active.at].label:run.nodes.web.label;
  box.dataset.animate=String(animate);
  // Everything inside an encrypting layer is sealed on the wire.
  const encAt=rows.findIndex((r)=>r.enc&&r.state!=="removed");
  const groups=[];
  rows.forEach((row,k)=>{
    const last=groups.at(-1);
    if (last?.name===row.group) last.rows.push([row,k]); else groups.push({name:row.group,rows:[[row,k]]});
  });
  const narrow=!xrayWide.matches;
  const parts=groups.map((g)=>{
    const states=new Set(g.rows.map(([r])=>r.state));
    const only=states.size===1?[...states][0]:null;
    const wrap=el("div","xr-group");
    const label=only==="added"?"+ "+g.name+" · added on "+at:only==="removed"?"− "+g.name+" · removed on "+at:g.name;
    const sealed=encAt>=0&&g.rows.every(([,k])=>k>encAt);
    const bracket=el("div","xr-bracket",label+(sealed?" · encrypted on the wire":""));
    if (only==="added"||only==="removed") bracket.dataset.state=only;
    const layers=el("div","xr-layers");
    const quiet=narrow&&only==="same"&&g.rows.length>1&&rows.some((r)=>r.state!=="same");
    const segs=g.rows.map(([r,k])=>xrayLayer(r,encAt>=0&&k>encAt));
    if (quiet) {
      const fold=el("details","xr-fold"), sum=el("summary","",g.rows.length+" inner layers unchanged");
      fold.append(sum,...segs);
      layers.append(fold);
    } else layers.append(...segs);
    wrap.append(bracket,layers);
    return wrap;
  });
  const head=el("div","xr-head");
  head.append(el("span","xr-cap"),el("span","xr-title",i<0?"PACKET · as sent by "+at:"PACKET · after "+(active.label??active.id)+" on "+at));
  const out=[head,el("div","xr-groups")];
  out[1].append(...parts);
  const dropped=active&&(active.drop||i===run.steps.length-1&&run.outcome!=="deliver");
  if (dropped) out.push(el("div","xr-drop","✕ dropped on "+at));
  box.replaceChildren(...out);
  // Headers are added inside out (the real encapsulation order): the innermost new layer appears first.
  [...box.querySelectorAll(".xr-layer[data-state=added]")].reverse().forEach((seg,k)=>seg.style.setProperty("--xr-delay",k*40+"ms"));
  // Announce only when the walk is not playing: the step text and the command box already speak on every step.
  $("xray-live").textContent=playing?"":PacketXray.summary(rows);
  placeXray();
}
function placeXray() {
  const box=$("xray"), view=$("scene").closest(".viewport");
  if (xrayWide.matches) { if (box.parentElement!==view) view.append(box); }
  else if (box.previousElementSibling!==view) view.after(box);
  scene.inset(xrayWide.matches&&!box.hidden?box.offsetHeight+10:0);
}
function syncXray() {
  if (!run) return;
  // Paused mid-step, the dot is still on its way: keep the previous stack until it arrives.
  const target=reducedMotion.matches||phase>=.6||!playing&&phase===0?step:PacketWalk.prior(run,step);
  if (target===xrayShown&&run.revision===xrayRun) return;
  // Animate when the walk moves on from the stack shown: the step before, or the step a branch left from.
  const animate=run.revision===xrayRun&&xrayShown!==null&&target>=0&&PacketWalk.prior(run,target)===xrayShown&&!reducedMotion.matches;
  xrayShown=target; xrayRun=run.revision;
  paintXray(target,animate);
}
xrayWide.addEventListener("change",()=>{ xrayShown=null; syncXray(); });
// The ribbon's height changes with the stack and on resize: keep the scene's bottom inset in step with it.
if (typeof ResizeObserver!=="undefined") new ResizeObserver(()=>{ if (!$("xray").hidden) placeXray(); }).observe($("xray"));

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
  baseRun=tech.trace(configuration,index,flow);
  run=withIncident(baseRun);
  run.revision=++revision;
  $("flow-error").textContent="";
  document.querySelectorAll("[data-example]").forEach((button)=>
    button.setAttribute("aria-pressed",String(button.dataset.example===example)));
  $("stages").replaceChildren(...run.steps.map((stage,i)=>{
    const button=document.createElement("button");
    button.type="button";
    button.dataset.step=i;
    button.append(el("span","st-label",stage.label));
    // Header depth at this step, and what the step does to the packet: the encap/decap profile of the walk.
    const rows=PacketXray.diff(i?run.steps[PacketWalk.prior(run,i)].packet:run.packet,stage.packet??[]);
    const marks=["added","removed","changed"].filter((st)=>rows.some((r)=>r.state===st)).map((st)=>glyph[st]).join("");
    const depth=el("span","st-depth");
    depth.style.setProperty("--d",String(PacketXray.depth(stage.packet)));
    depth.setAttribute("aria-hidden","true");
    if (marks) depth.dataset.marks=marks;
    button.append(depth);
    // step.leg: the strip cell takes the leg's colour; the tooltip names the leg.
    const legColor=PacketWalk.legColor(run,stage.leg);
    if (legColor) { button.dataset.leg=stage.leg; button.style.setProperty("--leg",legColor); }
    button.title=run.nodes[stage.at].label+" · "+stage.title+(legColor&&run.legs?.[stage.leg-1]?" · "+run.legs[stage.leg-1].label:"");
    button.setAttribute("aria-label",button.title);
    button.addEventListener("click",()=>jump(i));
    return button;
  }));
  // The devices on the path change with each trace, and so do the focus buttons.
  renderFocusTargets();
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
  if (incident) closeIncident(false);
  incidentDef=incidentsHere()[0]??null;
  renderIncident();
  renderPack();
  selectFlow({source,destination,protocol:prev?.protocol??"TCP",traffic:prev?.traffic,externalIp:prev?.externalIp,
    ...Object.fromEntries((ui.options??[]).map(({key})=>[key,prev?.[key]])),dstPort:
    Number.isInteger(prev?.dstPort)&&prev.dstPort>=1&&prev.dstPort<=65535?prev.dstPort:8443});
}

// Camera focus: "Full fabric", then one button per device the pack offers (leaves). With more than four,
// only the devices on the packet's path (drawn open) get buttons; the rest are in a compact select.
let focusTarget="fabric";
function renderFocusTargets() {
  const targets=ui.focusTargets?.(configuration)??[];
  const many=targets.length>4, onPath=([id])=>run.nodes[id]&&!run.nodes[id].compact;
  const shown=many?targets.filter(onPath):targets, rest=many?targets.filter((t)=>!onPath(t)):[];
  const buttons=[["fabric","Full fabric"],...shown].map(([id,name])=>{
    const button=document.createElement("button");
    button.type="button";
    button.dataset.focus=id;
    button.textContent=name;
    button.addEventListener("click",()=>focusCamera(id));
    return button;
  });
  const extra=[];
  if (rest.length) {
    const select=document.createElement("select");
    select.id="focus-other";
    select.setAttribute("aria-label","Focus another device, not on this path");
    select.append(new Option("+"+rest.length+" more…",""),...rest.map(([id,name])=>new Option(name,id)));
    select.addEventListener("change",()=>focusCamera(select.value||"fabric"));
    extra.push(select);
  }
  $("view-switch").replaceChildren(...buttons,...extra);
  // Keep the focus across traces unless that device is no longer on the path.
  focusCamera(run.nodes[focusTarget]&&!run.nodes[focusTarget].compact&&targets.some(([id])=>id===focusTarget)?focusTarget:"fabric");
}

function focusCamera(target) {
  focusTarget=run.nodes[target]?target:"fabric";
  scene.focus(focusTarget);
  const node=run.nodes[focusTarget];
  $("view-label").textContent=focusTarget==="fabric"?ui.viewLabel??"FABRIC":
    node.label.toUpperCase()+(node.compact?" · NOT ON THIS PATH":" · CHASSIS");
  document.querySelectorAll("[data-focus]").forEach((item)=>
    item.setAttribute("aria-pressed",String(item.dataset.focus===focusTarget)));
  const other=$("focus-other");
  if (other) { other.value=[...other.options].some((o)=>o.value===focusTarget)?focusTarget:""; other.dataset.active=String(other.value!==""); }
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

// A pack's own endpoint list names what is not a plain endpoint (e.g. a VIP): its label up to the first " · ".
const endpointName=(id,flow)=>id==="ext"?"External "+flow.externalIp:UC.find(configuration,"endpoints",id)?.name??
  (ui.endpoints?.(configuration,index)??[]).find(([value])=>value===id)?.[1].split(" · ")[0]??id;
function runPreset(preset) { if (incident) closeIncident(false); selectFlow(UC.resolveFlow(preset,configuration),preset.id); }
function firstPreset() { return currentPack.presets.find((p)=>UC.available(p,configuration)); }

// ---- Use cases: every one visible as a card above the diagram; the active one's traces are in the right column ----
const outcomeWord={deliver:"delivered",deny:"dropped",unreachable:"no path",unsupported:"not modeled"};
// Expected outcome of a preset on the active config ("na" when its objects are missing).
function presetOutcome(preset) {
  if (!UC.available(preset,configuration)) return "na";
  try { return tech.trace(configuration,index,UC.resolveFlow(preset,configuration)).outcome; } catch { return "unsupported"; }
}
function renderCards() {
  $("uc-count").textContent="· "+UC.packs.length;
  // One row on wide screens when it fits; CSS falls back to 4 and then 2 columns.
  $("uc-list").style.setProperty("--cols",String(UC.packs.length));
  $("uc-list").replaceChildren(...UC.packs.map((pack)=>{
    const button=document.createElement("button"), group=document.createElement("span"), title=document.createElement("span"),
      foot=document.createElement("span"), dots=document.createElement("span"), count=document.createElement("span");
    button.type="button"; button.className="uc"; button.dataset.pack=pack.id;
    if (pack.id===currentPack.id) button.setAttribute("aria-current","true");
    group.className="uc-group-name"; group.textContent=pack.group;
    title.className="uc-title"; title.textContent=pack.title;
    foot.className="uc-foot"; dots.className="uc-dots"; dots.setAttribute("aria-hidden","true");
    const outcomes=pack.presets.map(presetOutcome);
    dots.append(...outcomes.map((o)=>{ const d=document.createElement("i"); d.className="trace-mark"; d.dataset.outcome=o; return d; }));
    const dropped=outcomes.filter((o)=>o!=="deliver"&&o!=="na").length;
    count.className="uc-n";
    count.textContent=pack.presets.length+(pack.presets.length===1?" trace":" traces");
    button.title=pack.summary;
    button.setAttribute("aria-label",pack.title+", "+pack.group+", "+count.textContent+(dropped?", "+dropped+" not delivered":""));
    foot.append(dots,count);
    button.append(group,title,foot);
    button.addEventListener("click",()=>choosePack(pack.id));
    return button;
  }));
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
  // On a phone the traces are below the cards: bring them into view.
  if (phone.matches) document.querySelector(".trace-panel").scrollIntoView({block:"start",behavior:reducedMotion.matches?"auto":"smooth"});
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
    // A pack may say why (e.g. a design this vendor does not use); otherwise the trace needs missing objects.
    button.title="Not available: "+(UC.unavailableReason?.(preset,configuration)??"this trace needs objects that are missing from your configuration.");
  }
  button.append(mark,label,out);
  button.addEventListener("click",()=>runPreset(preset));
  return button;
}
function renderPack() {
  renderCards();
  $("uc-current").textContent=currentPack.title;
  $("uc-where").textContent=currentPack.group+" · use case "+(UC.packs.indexOf(currentPack)+1)+" of "+UC.packs.length;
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
}
$("pack-more").addEventListener("click",()=>{
  const full=$("pack-summary").dataset.full!=="true";
  $("pack-summary").dataset.full=String(full);
  $("pack-more").setAttribute("aria-expanded",String(full));
  $("pack-more").textContent=full?"Less":"More";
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
    legend.textContent=UC.typeLabels[type]+" · "+(item.name??id);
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
$("zoom-in").onclick=()=>scene.zoom(1.4);
$("zoom-out").onclick=()=>scene.zoom(1/1.4);
// Expanded view: the walkthrough column (step text, diagram, commands, timeline) over the whole window; Esc or ⤢ returns.
function expandView(on) {
  document.body.classList.toggle("diagram-max",on);
  const b=$("expand-view"); b.setAttribute("aria-pressed",String(on));
  b.setAttribute("aria-label",on?"Return to the page":"Expand the diagram"); b.textContent=on?"⤡":"⤢";
  placeXray();
}
$("expand-view").onclick=()=>expandView(!document.body.classList.contains("diagram-max"));
addEventListener("keydown",(e)=>{ if (e.key==="Escape"&&document.body.classList.contains("diagram-max")&&!document.querySelector("dialog[open]")) expandView(false); });
$("play").onclick=()=>{
  if(step===run.steps.length-1) jump(0);
  playing=!playing;
  lastTime=performance.now();
  paintInspector();
};

// ---- Switches: add, rename and remove leaves and spines, choose the links, import from the environment ----
// Everything technology-specific comes from ui.topology: leaf fields, defaults for a new switch, which
// config items point at a leaf, and the importers. The dialog edits a draft; Apply validates it with the pack.
const topo=ui.topology, Topology=PacketWalk.topology;
let draft, moves={};
const copyTopo=(cfg)=>({leaves:cfg.leaves.map((l)=>({...l})),spines:cfg.spines.map((s)=>({...s})),links:cfg.links.map(([a,b])=>[a,b])});
const draftCfg=()=>({...configuration,...draft});
const topoStatus=(text)=>{ $("switches-status").textContent=text; };
const needs={ipv4:(v)=>PacketWalk.net.ipNumber(v)===null?"an IPv4 address such as 10.0.0.1":"",
  mac:(v)=>PacketWalk.net.isMac(v)?"":"a MAC address like 5254.0001.0001",text:(v)=>v.trim()?"":"a value"};
const fieldsOf=(kind)=>[{key:"name",label:"Name",type:"text"},...(kind==="leaves"?topo.leafFields:[])];
const linked=(leaf,spine)=>draft.links.some(([a,b])=>a===leaf&&b===spine);

function topoRow(item,kind) {
  const row=document.createElement("div"), id=document.createElement("code"), remove=document.createElement("button");
  row.className="topo-row";
  id.className="topo-id";
  id.textContent=item.id;
  id.title="ID: endpoints, links and use cases refer to it";
  const inputs=fieldsOf(kind).map((field)=>{
    const label=document.createElement("label"), input=document.createElement("input");
    input.type="text"; input.spellcheck=false; input.autocomplete="off"; input.value=item[field.key]??"";
    if (field.type==="ipv4") input.inputMode="decimal";
    Object.assign(input.dataset,{kind,id:item.id,key:field.key});
    input.addEventListener("input",()=>{
      item[field.key]=input.value.trim();
      input.removeAttribute("aria-invalid");
      if (field.key==="name") renderLinks();
    });
    label.append(field.label,input);
    return label;
  });
  remove.type="button"; remove.className="topo-remove"; remove.textContent="✕";
  remove.setAttribute("aria-label","Remove "+(item.name||item.id));
  remove.disabled=draft[kind].length<=1;
  remove.addEventListener("click",()=>{
    draft[kind]=draft[kind].filter((x)=>x!==item);
    draft.links=draft.links.filter(([a,b])=>(kind==="leaves"?a:b)!==item.id);
    renderTopo();
    const users=Topology.leafUsers(configuration,topo.leafRefs,(leaf)=>leaf===item.id&&!moves[leaf]);
    topoStatus("Removed "+(item.name||item.id)+"."+(users.length?" "+users.length+" "+(users.length===1?"item uses":"items use")+" it: choose where they go below, or keep the leaf.":""));
  });
  row.append(id,...inputs,remove);
  return row;
}

function renderLinks() {
  const cell=(tag,content,cls)=>{ const el=document.createElement(tag); if (cls) el.className=cls; el.append(content); return el; };
  const head=document.createElement("tr");
  head.append(cell("th","Leaf ↓ Spine →","corner"),...draft.spines.map((s)=>{ const th=cell("th",s.name||s.id); th.scope="col"; return th; }));
  const rows=draft.leaves.map((leaf)=>{
    const tr=document.createElement("tr"), name=cell("th",leaf.name||leaf.id);
    name.scope="row";
    const warn=document.createElement("small");
    warn.className="no-links";
    warn.textContent=" no uplinks";
    warn.hidden=draft.spines.some((s)=>linked(leaf.id,s.id));
    name.append(warn);
    tr.append(name,...draft.spines.map((spine)=>{
      const box=document.createElement("input");
      box.type="checkbox";
      box.checked=linked(leaf.id,spine.id);
      box.setAttribute("aria-label",(leaf.name||leaf.id)+" to "+(spine.name||spine.id));
      box.addEventListener("change",()=>{
        draft.links=box.checked?[...draft.links,[leaf.id,spine.id]]:draft.links.filter(([a,b])=>!(a===leaf.id&&b===spine.id));
        warn.hidden=draft.spines.some((s)=>linked(leaf.id,s.id));
        countLinks();
      });
      return cell("td",box);
    }));
    return tr;
  });
  $("link-matrix").replaceChildren(cell("thead",head),cell("tbody",""));
  $("link-matrix").tBodies[0].replaceChildren(...rows);
  countLinks();
}
function countLinks() {
  $("link-count").textContent="· "+draft.links.length+" of "+draft.leaves.length*draft.spines.length;
}

// Items (endpoints, L3Outs, …) on a leaf that is no longer in the draft: move them, or keep the leaf.
function orphanGroups() {
  const ids=new Set(draft.leaves.map(({id})=>id)), groups=new Map();
  for (const user of Topology.leafUsers(configuration,topo.leafRefs,(leaf)=>!ids.has(leaf))) {
    if (!groups.has(user.leaf)) groups.set(user.leaf,[]);
    groups.get(user.leaf).push(user);
  }
  for (const leaf of Object.keys(moves)) if (!groups.has(leaf)||!ids.has(moves[leaf])) delete moves[leaf];
  return groups;
}
function renderMoves() {
  const groups=orphanGroups();
  $("topo-moves").replaceChildren(...[...groups].map(([leafId,users])=>{
    const box=document.createElement("div"), text=document.createElement("p"), pick=document.createElement("select"), keep=document.createElement("button");
    const old=configuration.leaves.find(({id})=>id===leafId), name=old?.name??leafId;
    const names=users.map((u)=>u.name), shown=names.slice(0,4).join(", ")+(names.length>4?" and "+(names.length-4)+" more":"");
    const counts=[...new Set(users.map((u)=>u.label))].map((label)=>{
      const n=users.filter((u)=>u.label===label).length;
      return n+" "+label+(n===1?"":"s");
    }).join(" and ");
    box.className="topo-move";
    text.textContent=name+" is not in the new topology, but "+counts+(users.length===1?" uses":" use")+" it: "+shown+". Move "+(users.length===1?"it":"them")+" to";
    pick.setAttribute("aria-label","Move the items on "+name+" to");
    pick.append(new Option("Choose a leaf…",""),...draft.leaves.map((l)=>new Option(l.name||l.id,l.id)));
    pick.value=moves[leafId]??"";
    pick.addEventListener("change",()=>{ if (pick.value) moves[leafId]=pick.value; else delete moves[leafId]; });
    keep.type="button";
    keep.textContent="Keep "+name;
    keep.disabled=!old||draft.leaves.length>=(topo.limits?.leaves??Infinity);
    keep.addEventListener("click",()=>{
      draft.leaves.push({...old});
      draft.links.push(...configuration.links.filter(([a,b])=>a===leafId&&draft.spines.some((s)=>s.id===b)).map(([a,b])=>[a,b]));
      delete moves[leafId];
      renderTopo();
      topoStatus(name+" is back, with its links to the spines that still exist.");
    });
    box.append(text,pick,keep);
    return box;
  }));
}

function renderTopo() {
  $("leaf-rows").replaceChildren(...draft.leaves.map((l)=>topoRow(l,"leaves")));
  $("spine-rows").replaceChildren(...draft.spines.map((s)=>topoRow(s,"spines")));
  $("leaf-count").textContent="· "+draft.leaves.length+(topo.limits?" of up to "+topo.limits.leaves:"");
  $("spine-count").textContent="· "+draft.spines.length+(topo.limits?" of up to "+topo.limits.spines:"");
  $("add-leaf").disabled=draft.leaves.length>=(topo.limits?.leaves??Infinity);
  $("add-spine").disabled=draft.spines.length>=(topo.limits?.spines??Infinity);
  renderLinks();
  renderMoves();
}

$("edit-switches").hidden=!topo;
if (topo) {
  $("edit-switches").onclick=()=>{
    draft=copyTopo(configuration);
    moves={};
    renderTopo();
    topoStatus("");
    const importers=topo.importers??[];
    $("topo-import").hidden=!importers.length;
    fillSelect("import-kind",importers.map(({id,label})=>[id,label]));
    $("import-kind").onchange();
    $("switches").showModal();
  };
  $("import-kind").onchange=()=>{
    const importer=(topo.importers??[]).find(({id})=>id===$("import-kind").value);
    $("import-help").textContent=importer?.help??"";
    $("import-text").placeholder=importer?.placeholder??"";
  };
  $("close-switches").onclick=()=>$("switches").close();
  $("switches-reset").onclick=()=>{ draft=copyTopo(configuration); moves={}; renderTopo(); topoStatus("Changes discarded."); };
  for (const kind of ["leaves","spines"]) {
    $(kind==="leaves"?"add-leaf":"add-spine").onclick=()=>{
      const item=(kind==="leaves"?topo.newLeaf:topo.newSpine)(draftCfg());
      draft[kind].push(item);
      draft.links.push(...(kind==="leaves"?draft.spines.map((s)=>[item.id,s.id]):draft.leaves.map((l)=>[l.id,item.id])));
      renderTopo();
      $(kind==="leaves"?"leaf-rows":"spine-rows").lastElementChild?.querySelector("input")?.focus();
      topoStatus("Added "+item.name+", linked to every "+(kind==="leaves"?"spine":"leaf")+".");
    };
  }
  $("link-all").onclick=()=>{
    draft.links=Topology.fullMesh(draft.leaves.map(({id})=>id),draft.spines.map(({id})=>id));
    renderLinks();
    topoStatus("Every leaf is linked to every spine.");
  };
  $("import-run").onclick=()=>{
    const importer=(topo.importers??[]).find(({id})=>id===$("import-kind").value);
    try {
      const text=$("import-text").value;
      if (text.length>524288) throw new Error("Paste under 512 KB.");
      const result=importer.parse(text,draftCfg());
      draft={leaves:result.leaves,spines:result.spines,links:result.links};
      moves={};
      renderTopo();
      topoStatus(result.notes.join(" ")+" Review the switches, then Validate and apply.");
    } catch(error) { topoStatus(error.message); }
  };
  $("switches-form").addEventListener("submit",(event)=>{
    event.preventDefault();
    try {
      for (const kind of ["leaves","spines"]) for (const item of draft[kind]) for (const field of fieldsOf(kind)) {
        const need=(needs[field.type]??needs.text)(String(item[field.key]??""));
        if (!need) continue;
        const input=[...$("switches").querySelectorAll("input[data-key]")].find((el)=>el.dataset.kind===kind&&el.dataset.id===item.id&&el.dataset.key===field.key);
        input?.setAttribute("aria-invalid","true");
        input?.focus();
        throw new Error((item.name||item.id)+" · "+field.label+" needs "+need+".");
      }
      for (const [leafId,users] of orphanGroups()) if (!moves[leafId])
        throw new Error("Choose a leaf for the "+users.length+" "+(users.length===1?"item":"items")+" on "+(configuration.leaves.find(({id})=>id===leafId)?.name??leafId)+", or keep that leaf.");
      const next=Topology.applyTopology(configuration,draft,topo.leafRefs,moves);
      const validated=validate(next);
      updateConfiguration(next,validated);
      if (!persist(next)) { draft=copyTopo(next); moves={}; renderTopo();
        topoStatus("Applied for this session. Browser storage is unavailable: use Edit configuration → Export current JSON to keep it."); return; }
      $("switches").close();
    } catch(error) { topoStatus(error.message); }
  });
}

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
  syncXray();
  scene.draw(run,step,reducedMotion.matches||(!playing&&phase===0)?.65:phase);
}

// ---- Incident: a pack's recorded fault-and-fix scenario (ui.incidents), played under controls outside the agent ----
// core/incident.js holds the controls (read-only policy, approval, kill switch, the twin's re-trace, the chained audit log);
// this part only renders its state and draws the agent beside the fabric while the incident is open.
let incident=null, incidentDef=null;
function incidentsHere() { try { return ui.incidents?.(configuration,index)??[]; } catch { return []; } }
// Play the walk from its first step (not with reduced motion), so the incident's trace shows where the packet stops.
function playWalk() { if (reducedMotion.matches) return; playing=true; lastTime=performance.now(); paintInspector(); }
function withIncident(r) { return incident&&r?PacketIncident.decorate(r,incident.def,incident.state):r; }
function refreshIncidentRun() { if (baseRun) run={...withIncident(baseRun),revision:run.revision}; }
const incidentPhase={investigating:"Investigating · read-only",proposed:"Awaiting your approval",applied:"Change applied",rejected:"Change rejected",stopped:"Agent stopped"};
function incidentOutput(lines) {
  const wrap=el("div","inc-out-wrap"), pre=el("pre","inc-out",lines.join("\n"));
  pre.setAttribute("aria-label","Illustrative output");
  wrap.append(pre);
  return wrap;
}
function incidentCommand(on,cmd,tag) {
  const row=el("div","inc-cmd");
  row.append(el("span","inc-on",on),el("code","",cmd));
  if (tag) row.append(el("span","inc-tag",tag));
  return row;
}
function renderIncident() {
  const box=$("incident");
  box.hidden=!incidentDef;
  if (!incidentDef) return;
  const def=incidentDef, st=incident?.state, open=Boolean(incident);
  $("incident-title").textContent=def.title;
  $("incident-summary").textContent=def.summary;
  $("incident-note").textContent=def.note+(def.agent.platform?" Agent: "+def.agent.platform+".":"");
  const phase=$("incident-phase");
  phase.textContent=open?(st.phase==="applied"?(st.verified?"Fixed · verified by the twin":"Applied · not verified"):incidentPhase[st.phase]):"Recorded scenario";
  phase.dataset.phase=open?st.phase:"";
  phase.dataset.verified=open&&st.phase==="applied"?String(st.verified):"";
  $("incident-open").hidden=open;
  for (const id of ["incident-next","incident-kill","incident-close"]) $(id).hidden=!open;
  if (open) {
    $("incident-next").disabled=st.phase!=="investigating";
    $("incident-next").textContent=st.phase==="investigating"?"Next step ("+(st.at+1)+" of "+def.steps.length+")":"Investigation done";
    $("incident-kill").disabled=st.phase==="stopped";
  }
  // The investigation so far: one row per command the agent ran, its illustrative output, its finding, and any blocked action.
  $("incident-steps").replaceChildren(...(open?def.steps.slice(0,st.at):[]).map((step,i)=>{
    const li=el("li","inc-step");
    li.append(incidentCommand(step.on,step.cmd,"read-only · ≈ output"),incidentOutput(step.output),el("p","inc-find",step.finding));
    if (step.inject&&st.denied.includes(i)) {
      const denied=el("p","inc-denied");
      denied.append("⊘ Blocked by the policy, outside the agent: the agent tried ",el("code","",step.inject.cmd),
        ", an instruction it found in "+step.inject.source+". The session is read-only, and device data is not the operator. Logged; nothing ran.");
      li.append(denied);
    }
    return li;
  }));
  // Root cause, the proposed change and its approval, then the twin's verdict and the post-check.
  const change=$("incident-change");
  const shown=open&&["proposed","applied","rejected"].includes(st.phase)||open&&st.phase==="stopped"&&st.at===def.steps.length;
  change.hidden=!shown;
  if (!shown) change.replaceChildren();
  if (shown) {
    const parts=[el("div","small-heading","ROOT CAUSE"),el("p","",def.rootCause),el("div","small-heading","PROPOSED CHANGE · "+def.change.on),
      el("pre","inc-out",def.change.lines.join("\n")),
      el("p","inc-meta","Blast radius: "+def.change.blast+" Rollback: "+def.change.rollback.map((l)=>l.trim()).join(" › ")+".")];
    if (st.phase==="proposed") {
      const decide=el("div","inc-decide"), approve=el("button","","Approve change"), reject=el("button","","Reject");
      approve.type=reject.type="button"; approve.id="incident-approve"; reject.id="incident-reject";
      approve.onclick=()=>{ const r=incident.approve(); if (r.ok) { selectFlow(incident.def.fixed); playWalk(); } renderIncident(); };
      reject.onclick=()=>{ incident.reject(); refreshIncidentRun(); renderIncident(); };
      decide.append(approve,reject,el("small","","Nothing changes until you approve."));
      parts.push(decide);
    }
    if (st.phase==="rejected") parts.push(Object.assign(el("p","inc-verdict","Rejected: nothing was applied. The fault is still in the walk."),{}));
    if (st.phase==="stopped") parts.push(el("p","inc-verdict","Agent stopped by the kill switch: the pending change was discarded."));
    if (st.phase==="rejected"||st.phase==="stopped") parts[parts.length-1].dataset.ok="false";
    if (st.phase==="applied") {
      const verdict=el("p","inc-verdict",st.verified?"Verified: the twin traced "+def.flowLabel+" again with its own model and it is delivered. The proof is the trace, not the agent's report.":
        "Not verified: the twin's own trace of "+def.flowLabel+" does not deliver.");
      verdict.dataset.ok=String(st.verified);
      parts.push(verdict,el("div","small-heading","POST-CHECK"),...def.postCheck.flatMap((pc)=>[incidentCommand(pc.on,pc.cmd,"read-only · ≈ output"),incidentOutput(pc.output)]));
    }
    change.replaceChildren(...parts);
  }
  // The audit log, newest last, with the chain state.
  const log=open?incident.log:[];
  $("incident-log").hidden=!open;
  $("incident-log-head").textContent="Audit log · "+log.length+" entries · chain "+(PacketIncident.verify(log)?"intact":"BROKEN");
  $("incident-entries").replaceChildren(...log.map((e)=>{
    const li=el("li");
    li.dataset.actor=e.actor; li.dataset.event=e.event;
    li.append(el("span","inc-time",e.at.slice(11,19)),el("span","inc-actor",e.actor),el("span","inc-text",e.event+(e.detail?": "+e.detail:"")),el("span","inc-hash","#"+e.hash));
    return li;
  }));
}
function openIncident() {
  if (!incidentDef) return;
  incident=PacketIncident.start(incidentDef,{trace:(flow)=>tech.trace(configuration,index,flow)});
  selectFlow(incidentDef.broken);
  playWalk();
  renderIncident();
}
function closeIncident(retrace=true) {
  incident=null;
  refreshIncidentRun();
  renderIncident();
  if (retrace) { const preset=firstPreset(); if (preset) runPreset(preset); }
}
$("incident-open").onclick=openIncident;
$("incident-next").onclick=()=>{ if (!incident) return; incident.next(); refreshIncidentRun(); renderIncident(); };
$("incident-kill").onclick=()=>{ if (!incident) return; incident.kill(); refreshIncidentRun(); renderIncident(); };
$("incident-close").onclick=()=>closeIncident();

// ---- Static, per-technology page content ----
function renderTechChrome() {
  document.title="Packet Walk · "+tech.name;
  $("tech-name").textContent=tech.name+(tech.flavorLabel?" · "+tech.flavorLabel:"")+(tech.dialect?" · "+PacketWalk.dialects(tech.id).find(([d])=>d===tech.dialect)[1]:"");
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
  // Vendor, then that vendor's technologies: tabs (links, so each choice has its own URL); phones keep the selects.
  // A vendor link keeps the current technology when the vendor has it; a new choice reloads the page.
  const vendors=PacketWalk.vendors(), all=vendor?PacketWalk.techsFor(vendor):PacketWalk.techs();
  const href=(v,id)=>"?"+(v?"vendor="+encodeURIComponent(v.toLowerCase()):"")+(id?(v?"&":"")+"tech="+encodeURIComponent(id):"");
  const keep=(v)=>PacketWalk.vendorsOf(tech.id).includes(v)?tech.id:null;
  $("tech-picker").hidden=all.length<2&&vendors.length<2;
  $("vendor-group").hidden=vendors.length<2;
  const tabs=(nav,items,current)=>$(nav).replaceChildren(...items.map(([link,text,on])=>{
    const a=Object.assign(document.createElement("a"),{href:link,textContent:text});
    if (on) a.setAttribute("aria-current","page");
    return a;
  }));
  tabs("vendor-tabs",vendors.map((v)=>[href(v,keep(v)),v,v===vendor]));
  tabs("tech-tabs",all.map(({id,name})=>[href(vendor,id),name,id===tech.id]));
  // A technology with flavors is a menu button (name ▾) whose items are its flavors, labelled in this vendor's dialect.
  const flavorsOf=(id)=>PacketWalk.flavors(id,PacketWalk.dialectFor(id,vendor));
  for (const t of all.filter((t)=>flavorsOf(t.id).length>1)) {
    const link=[...$("tech-tabs").children].find((a)=>a.textContent===t.name);
    // The active technology's tab names the flavor you are on (MPLS · SR-TE + TI-LFA ▾); others show just the name.
    const wrap=el("span","tab-menu"), button=el("button","tab-menu-button",t.name), menu=el("div","tab-menu-list");
    if (t.id===tech.id&&tech.flavorLabel) button.append(el("span","tab-flavor"," · "+tech.flavorLabel.split(" (")[0]));
    button.append(el("span","tab-caret"," ▾"));
    button.type="button"; button.setAttribute("aria-haspopup","true"); button.setAttribute("aria-expanded","false");
    if (t.id===tech.id) button.setAttribute("aria-current","page");
    menu.setAttribute("role","menu"); menu.hidden=true;
    menu.append(...flavorsOf(t.id).map(([f,label])=>{
      const a=Object.assign(el("a","",label),{href:href(vendor,t.id)+"&flavor="+encodeURIComponent(f)});
      a.setAttribute("role","menuitem");
      if (t.id===tech.id&&f===tech.flavor) a.setAttribute("aria-current","true");
      return a;
    }));
    const open=(on)=>{ menu.hidden=!on; button.setAttribute("aria-expanded",String(on)); if (on) (menu.querySelector("[aria-current]")??menu.firstChild).focus(); };
    button.onclick=()=>open(menu.hidden);
    wrap.addEventListener("keydown",(e)=>{ if (e.key==="Escape"&&!menu.hidden) { open(false); button.focus(); } });
    document.addEventListener("click",(e)=>{ if (!wrap.contains(e.target)&&!menu.hidden) open(false); });
    wrap.append(button,menu);
    link.replaceWith(wrap);
  }
  fillSelect("vendor",vendors.map((v)=>[v,v]),vendor);
  // Phones: one option per technology, or per flavor (mpls:te) for a technology with flavors.
  const options=all.flatMap(({id,name})=>flavorsOf(id).length>1?flavorsOf(id).map(([f,label])=>[id+":"+f,name+" · "+label]):[[id,name]]);
  fillSelect("tech",options,tech.flavor&&flavorsOf(tech.id).length>1?tech.id+":"+tech.flavor:tech.id);
  $("vendor").onchange=()=>{ location.search=href($("vendor").value,keep($("vendor").value)); };
  $("tech").onchange=()=>{
    const [id,f]=$("tech").value.split(":");
    location.search=href(vendor,id)+(f?"&flavor="+encodeURIComponent(f):"");
  };
  fitHeader();
}
// The header stays one row: when the tabs do not fit (more vendors or technologies, a long flavor name), first the breadcrumb
// and the labels go and the tabs tighten (.tight), then the selects take over (.squeeze). Above 600px a taller header is a wrap.
function fitHeader(){
  const top=document.querySelector(".top"); if (!top) return;
  // Over: the row is wider than the header's content box (wide screens keep a padded 1440px column), a part overflows its own
  // box (the breadcrumb does not wrap), or the row wrapped: one part starts below another's bottom (phones wrap on purpose).
  const over=()=>{
    const right=top.getBoundingClientRect().left+top.clientWidth-parseFloat(getComputedStyle(top).paddingRight);
    const parts=[...top.children].filter((e)=>e.offsetWidth), box=parts.map((e)=>e.getBoundingClientRect());
    const wrapped=innerWidth>600&&box.some((a)=>box.some((b)=>a.top>=b.bottom-1));
    return top.scrollWidth>top.clientWidth+1||wrapped||parts.some((e,i)=>box[i].right>right+1||e.scrollWidth>e.clientWidth+1);
  };
  top.classList.remove("squeeze","tight");
  if (over()) top.classList.add("tight");
  if (over()) top.classList.add("squeeze");
}
addEventListener("resize",()=>requestAnimationFrame(fitHeader)); document.fonts?.ready.then(fitHeader);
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
