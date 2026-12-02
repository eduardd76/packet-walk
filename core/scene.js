"use strict";
// Packet Walk 3D scene: a hand-written canvas projection, no WebGL. It draws only from the run a
// tech pack's trace() returns. Node capabilities, not technology names, decide the shape:
//   node.pipeline → open chassis with one block per step (node.standby labels before traffic arrives)
//   node.compact → closed, dimmed device with its name only (a leaf the current packet does not use);
//   node.type==="Endpoint" → small host box (node.shape "cloud" → a cloud); anything else → device box.
// Optional hints: node.size "slim" (tray sized to its blocks), node.accent "ember" (warm palette, brick wall) or "steel" (cool blue-grey),
// step.leg + run.legs (one colour and one band of blocks per leg), step.badge {text, tone} (a verdict pill).
// Step IDs with roles: ingress (enters from the "web" node), transit (via run.spine),
// deliver (exits to the "app" node), policy (red when run.outcome is "deny").
// Branches (a replicated packet): step.from (the copy's path starts at that earlier step; hop, transit, via and deliver
// still shape the rest), step.to (an endpoint the copy is handed to, drawn like deliver to "app"; not on ingress, transit
// or via steps); every branch stays drawn, and a step with drop:true stays red.

function createScene(canvas, onSelect) {
  const ctx = canvas.getContext("2d");
  const mint = "#7cf6c9";
  const red = "#ff9b92";
  const packetRed = "#ff1a3c";
  const packetCore = "#ffd9df";
  const camera = {yaw:-.14,pitch:.65,target:"fabric",zoom:1,panX:0,panY:0};
  const zoomLimits = [1,4];
  const palettes = {
    chassis:["#223840","#2c4951","#172d35"],
    rail:["#29434a","#45646b","#20363c"],
    node:["#213d49","#365964","#172f39"],
    down:["#392c3a","#57404e","#312731"],
    step:["#24444c","#31565f","#1e3840"],
    done:["#275249","#35675e","#21483e"],
    active:["#28715f","#409a83","#235b50"],
    blocked:["#733739","#9d5150","#572c33"],
    compact:["#16262c","#1f343b","#122127"],
    emberChassis:["#3a2a24","#4a3529","#2c201b"],
    emberRail:["#4a3128","#6e4a37","#3a2620"],
    emberStud:["#4d3428","#6a4a3a","#3a281f"]
  };
  // node.accent: a palette for the tray, its rails and studs, its edge, its label, and its peer links (line, faint line, label).
  const accents = {
    ember:{chassis:palettes.emberChassis,rail:palettes.emberRail,stud:palettes.emberStud,edge:"#a06a4a",studEdge:"#b07c5a",label:"#ffd9bf",
      link:"#c9784a",faint:"rgba(201,120,74,.35)",linkLabel:"#f0b48c",wall:"brick"},
    steel:{chassis:["#243446","#2f4459","#1b2938"],rail:["#2c3f55","#4a6684","#223244"],stud:["#30465c","#4a6684","#223244"],edge:"#6f8fb3",studEdge:"#8aa8c8",
      label:"#dbe8f7",link:"#7f9fc4",faint:"rgba(127,159,196,.35)",linkLabel:"#c3d6ee"}
  };
  let previous = "";
  let pointer = null;
  const pointers = new Map();   // every active pointer, so two touches can pinch
  let pinch = null;
  let hitRegions = [];

  function hit(event) {
    const rect = canvas.getBoundingClientRect();
    const x = event.clientX-rect.left, y = event.clientY-rect.top;
    return hitRegions.findLast(({corners}) => {
      let sign = 0;
      for (let i=0;i<corners.length;i++) {
        const a = corners[i], b = corners[(i+1)%corners.length];
        const side = Math.sign((b.x-a.x)*(y-a.y)-(b.y-a.y)*(x-a.x));
        if (side && sign && side!==sign) return false;
        sign ||= side;
      }
      return true;
    });
  }

  let bottomInset=0;
  // Zoom by factor f around (cx, cy) in canvas pixels: the point under the cursor stays put.
  function zoomAt(f, cx, cy) {
    const w=canvas.clientWidth, h=canvas.clientHeight;
    const zoom=Math.max(zoomLimits[0],Math.min(zoomLimits[1],camera.zoom*f)), k=zoom/camera.zoom;
    const ox=cx-w/2, oy=cy-(h-bottomInset)/2;
    camera.panX=ox-(ox-camera.panX)*k;
    camera.panY=oy-(oy-camera.panY)*k;
    camera.zoom=zoom;
    clampPan();
  }
  function clampPan() {
    if (camera.zoom===1) { camera.panX=0; camera.panY=0; return; }
    const mx=canvas.clientWidth*camera.zoom/2, my=canvas.clientHeight*camera.zoom/2;
    camera.panX=Math.max(-mx,Math.min(mx,camera.panX));
    camera.panY=Math.max(-my,Math.min(my,camera.panY));
  }
  const unzoom=()=>Object.assign(camera,{zoom:1,panX:0,panY:0});
  function local(event) {
    const rect=canvas.getBoundingClientRect();
    return {x:event.clientX-rect.left,y:event.clientY-rect.top};
  }
  function pinchState() {
    const [a,b]=[...pointers.values()];
    return {d:Math.hypot(a.x-b.x,a.y-b.y)||1,x:(a.x+b.x)/2,y:(a.y+b.y)/2};
  }

  canvas.addEventListener("pointerdown",(event) => {
    if (event.pointerType==="mouse" && event.button !== 0) return;
    if (pointers.size>=2) return;
    pointers.set(event.pointerId,local(event));
    canvas.setPointerCapture(event.pointerId);
    if (pointers.size===2) {
      if (pointer) pointer.dragging=true;   // a pinch never selects a block
      pinch=pinchState();
      return;
    }
    pointer = {id:event.pointerId,x:event.clientX,y:event.clientY,dx:0,dy:0,dragging:false};
  });
  canvas.addEventListener("pointermove",(event) => {
    if (!pointers.size) {
      canvas.dataset.hover = String(Boolean(hit(event)));
      return;
    }
    if (!pointers.has(event.pointerId)) return;
    pointers.set(event.pointerId,local(event));
    if (pointers.size===2) {
      const now=pinchState();
      camera.panX+=now.x-pinch.x;
      camera.panY+=now.y-pinch.y;
      zoomAt(now.d/pinch.d,now.x,now.y);
      pinch=now;
      return;
    }
    if (pointer?.id !== event.pointerId) return;
    pointer.dx += event.clientX-pointer.x;
    pointer.dy += event.clientY-pointer.y;
    pointer.x = event.clientX;
    pointer.y = event.clientY;
    if (pointer.dragging || Math.hypot(pointer.dx,pointer.dy)>5) {
      pointer.dragging = true;
      canvas.dataset.hover = "false";
      if (event.shiftKey && camera.zoom>1) {
        camera.panX+=pointer.dx;
        camera.panY+=pointer.dy;
        clampPan();
      } else {
        camera.yaw = Math.max(-.55,Math.min(.55,camera.yaw+pointer.dx*.006));
        camera.pitch = Math.max(.4,Math.min(1.08,camera.pitch+pointer.dy*.006));
      }
      pointer.dx = 0;
      pointer.dy = 0;
    }
  });
  canvas.addEventListener("pointerup",(event) => {
    pointers.delete(event.pointerId);
    if (pointers.size<2) pinch=null;
    if (pointer?.id !== event.pointerId) return;
    const picked = !pointer.dragging && !pointers.size && hit(event);
    pointer = null;
    if (picked) onSelect(picked.index);
  });
  for (const type of ["pointercancel","lostpointercapture"]) {
    canvas.addEventListener(type,(event) => {
      pointers.delete(event.pointerId);
      if (pointers.size<2) pinch=null;
      if (pointer?.id===event.pointerId) pointer=null;
    });
  }
  // A trackpad pinch arrives as a wheel event with ctrlKey. A plain wheel keeps scrolling the page.
  canvas.addEventListener("wheel",(event) => {
    if (!event.ctrlKey && !event.metaKey) return;
    event.preventDefault();
    const at=local(event);
    zoomAt(Math.exp(-Math.max(-50,Math.min(50,event.deltaY))*.008),at.x,at.y);
  },{passive:false});

  // Chassis size: a "slim" node (a device with a few steps, e.g. a firewall) is sized to its blocks; others get the standard tray.
  function chassis(node,count) {
    return node.size==="slim"?{hw:.78*(Math.max(1,count)-1)+.95,hd:.8}:{hw:2.62,hd:1.35};
  }
  function layoutStages(run) {
    const steps=new Map(), layout={}, sizes={}, bands={};
    for (const [id,node] of Object.entries(run.nodes).filter(([,n])=>n.pipeline)) {
      const [x,y,z]=node.xyz;
      const current=run.steps.filter(({at})=>at===id);
      // Keep the boards visible before they receive traffic, including after a drop.
      const stages=current.length?current:(node.standby??[]).map((label)=>({label}));
      sizes[id]=chassis(node,Math.max(current.length,node.standby?.length??0));
      const place=(stage,xyz,hw,hd)=>{
        const index=run.steps.indexOf(stage);
        if (index>=0) steps.set(stage.id,xyz);
        return {stage,xyz,index,hw,hd};
      };
      if (node.size==="slim") {
        layout[id]=stages.map((stage,i)=>place(stage,[x+(i-(stages.length-1)/2)*1.56,y+.19,z],.72,.42));
        continue;
      }
      const legs=[...new Set(stages.map((s)=>s.leg??0))];
      if (legs.length<2) {
        // The standard tray: 3 columns in a serpentine, 2 rows (tighter rows above 6 steps).
        const compact=stages.length>6;
        layout[id]=stages.map((stage,i)=>{
          const row=Math.floor(i/3), column=row%2===0?i%3:2-i%3;
          return place(stage,[x+(column-1)*1.50,y+.19,z+(compact?.77-row*.77:.61-row*1.16)],.70,compact?.33:.46);
        });
        continue;
      }
      // Steps of more than one leg (step.leg): one band per leg, front to back, rows of up to 4 read left to right,
      // in a wider tray so every block keeps room for its label.
      const groups=legs.map((l)=>stages.filter((s)=>(s.leg??0)===l));
      const rows=groups.flatMap((g,gi)=>Array.from({length:Math.ceil(g.length/4)},(_,r)=>({leg:legs[gi],items:g.slice(r*4,r*4+4)})));
      const gap=Math.min(1.16,2.3/rows.length), hd=Math.min(.42,gap*.4), rowZ=(r)=>z+gap*(rows.length-1)/2-r*gap;
      sizes[id]={hw:3.3,hd:1.35};
      layout[id]=rows.flatMap((row,r)=>row.items.map((stage,c)=>place(stage,[x+(c-1.5)*1.5,y+.19,rowZ(r)],.68,hd)));
      bands[id]=groups.map((g,gi)=>{
        const mine=rows.map((row,r)=>row.leg===legs[gi]?rowZ(r):null).filter((v)=>v!==null);
        return {leg:legs[gi],z:(Math.max(...mine)+Math.min(...mine))/2,hd:(Math.max(...mine)-Math.min(...mine))/2+gap*.48};
      });
    }
    return {layout,steps,sizes,bands};
  }

  function draw(run, step, position) {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    const density = Math.min(devicePixelRatio || 1,2);
    const key = [w,h,density,step,run.revision,run.spine,camera.target,camera.yaw,camera.pitch,camera.zoom,camera.panX,camera.panY,position].join();
    if (key===previous) return;
    previous=key;
    const bufferWidth=Math.round(w*density), bufferHeight=Math.round(h*density);
    if (canvas.width!==bufferWidth || canvas.height!==bufferHeight) {
      canvas.width=bufferWidth;
      canvas.height=bufferHeight;
    }
    ctx.setTransform(density,0,0,density,0,0);
    ctx.clearRect(0,0,w,h);
    hitRegions=[];

    const showFabric=camera.target==="fabric";
    const sinYaw=Math.sin(camera.yaw), cosYaw=Math.cos(camera.yaw);
    const sinPitch=Math.sin(camera.pitch), cosPitch=Math.cos(camera.pitch);
    function view([x,y,z]) {
      const d=z*cosYaw-x*sinYaw;
      return {x:x*cosYaw+z*sinYaw,y:d*sinPitch-y*cosPitch,d:d*cosPitch+y*sinPitch};
    }
    const visible = Object.entries(run.nodes).filter(([id])=>showFabric || id===camera.target);
    const {layout,steps,sizes,bands}=layoutStages(run);
    const extents = visible.flatMap(([id,node]) => {
      const [x,y,z]=node.xyz;
      const spread=node.pipeline ? sizes[id].hw : 1.05;
      const depth=node.pipeline ? sizes[id].hd+.01 : .47;
      return [[-spread,-depth],[-spread,depth],[spread,-depth],[spread,depth]]
        .flatMap(([dx,dz])=>[view([x+dx,y+.39,z+dz]),view([x+dx,y-.51,z+dz])]);
    });
    const left=Math.min(...extents.map(({x})=>x)), right=Math.max(...extents.map(({x})=>x));
    const top=Math.min(...extents.map(({y})=>y)), bottom=Math.max(...extents.map(({y})=>y));
    // A docked overlay (the packet x-ray) covers the bottom: fit the fabric into the area above it.
    const scale=Math.min((w-26)/(right-left),Math.max(40,h-110-bottomInset)/(bottom-top))*camera.zoom;
    function project(point) {
      const p=view(point);
      return {x:w/2+camera.panX+(p.x-(left+right)/2)*scale,y:(h-bottomInset)/2+camera.panY+(p.y-(top+bottom)/2)*scale,d:p.d};
    }

    function line(a,b,color,width=1,dash=[]) {
      const p=project(a), q=project(b);
      ctx.beginPath();
      ctx.moveTo(p.x,p.y);
      ctx.lineTo(q.x,q.y);
      ctx.strokeStyle=color;
      ctx.lineWidth=width;
      ctx.setLineDash(dash);
      ctx.stroke();
      ctx.setLineDash([]);
    }

    function box([x,y,z],halfWidth,halfDepth,height,palette,edge) {
      const a=x-halfWidth, b=x+halfWidth, f=z+halfDepth, n=z-halfDepth, bottom=y-height;
      const corners=[[a,y,f],[b,y,f],[b,y,n],[a,y,n],[a,bottom,f],[b,bottom,f],[b,bottom,n],[a,bottom,n]].map(project);
      const side=sinYaw<0 ? [1,2,6,5] : [3,0,4,7];
      const front=[4,5,1,0], top=[0,1,2,3];
      for (const [i,face] of [[0,front],[2,side],[1,top]]) {
        ctx.beginPath();
        face.forEach((corner,j) => {
          const {x:px,y:py}=corners[corner];
          if (j===0) ctx.moveTo(px,py);
          else ctx.lineTo(px,py);
        });
        ctx.closePath();
        ctx.fillStyle=palette[i];
        ctx.fill();
        ctx.strokeStyle=edge;
        ctx.lineWidth=1;
        ctx.stroke();
      }
      return [top,front,side].map((face)=>face.map((index)=>corners[index]));
    }

    function label(text,point,color,size,maxWidth) {
      const {x,y}=project(point);
      ctx.font="650 "+(size*Math.min(camera.zoom,2)).toFixed(1)+"px ui-monospace, monospace";
      ctx.textAlign="center";
      ctx.textBaseline="middle";
      ctx.lineWidth=2.6;
      ctx.strokeStyle="#0b1a20";
      ctx.strokeText(text,x,y,maxWidth);
      ctx.fillStyle=color;
      ctx.fillText(text,x,y,maxWidth);
    }

    // Labels are queued and placed last, highest priority first: a label that would cover one already placed
    // tries its alternative points and a nudge up or down; optional ones are skipped when nothing fits.
    // Text that is too wide shrinks, then narrows a little, and only then is cut with an ellipsis.
    const queue=[];
    const put=(text,point,color,size,prio,options={})=>{ if (text) queue.push({text:String(text),point,color,size,prio,...options}); };
    // Too wide: first a slightly smaller font (down to 80%), then glyphs down to 62% width (fillText's maxWidth),
    // and only then an ellipsis.
    function fit(text,max,px) {
      if (!max||ctx.measureText(text).width<=max) return text;
      for (let f=.94;f>=.8;f-=.06) {
        ctx.font="650 "+(px*f).toFixed(1)+"px ui-monospace, monospace";
        if (ctx.measureText(text).width<=max) return text;
      }
      if (ctx.measureText(text).width<=max*1.6) return text;
      let cut=text;
      while (cut.length>1&&ctx.measureText(cut+"…").width>max*1.6) cut=cut.slice(0,-1);
      return cut+"…";
    }
    function flush(reserved=[]) {
      const placed=[...reserved];
      const overlaps=(r)=>placed.some((q)=>r.x<q.x+q.w&&q.x<r.x+r.w&&r.y<q.y+q.h&&q.y<r.y+r.h);
      const covered=(r)=>placed.reduce((sum,q)=>sum+Math.max(0,Math.min(r.x+r.w,q.x+q.w)-Math.max(r.x,q.x))*Math.max(0,Math.min(r.y+r.h,q.y+q.h)-Math.max(r.y,q.y)),0);
      ctx.textAlign="center";
      ctx.textBaseline="middle";
      for (const item of queue.sort((a,b)=>a.prio-b.prio)) {
        const px=item.size*Math.min(camera.zoom,2);
        ctx.font="650 "+px.toFixed(1)+"px ui-monospace, monospace";
        const text=fit(item.text,item.maxWidth,px);
        const tw=Math.min(ctx.measureText(text).width,item.maxWidth??Infinity)+(item.pill?14:4), th=px+(item.pill?8:2);
        let spot=null, best=null;
        // Each point with a nudge of one line up or down first; only if none is free, two lines (a label that must show
        // moves a little further rather than land on another one).
        for (const nudges of item.force?[[0]]:[[0,-(th+1),th+1],[-2*(th+1),2*(th+1)]]) {
          for (const point of [item.point,...(item.alts??[])]) {
            const p=project(point);
            for (const dy of nudges) {
              // Kept inside the canvas first, so the overlap test sees where the label will really be.
              const x=p.x+Math.max(2-(p.x-tw/2),Math.min(0,w-2-(p.x+tw/2)));
              const y=p.y+dy+Math.max(2-(p.y+dy-th/2),Math.min(0,h-bottomInset-2-(p.y+dy+th/2)));
              const r={x:x-tw/2,y:y-th/2,w:tw,h:th};
              if (item.force||!overlaps(r)) { spot={x,y,r}; break; }
              const c=covered(r);
              if (!best||c<best.c) best={c,x,y,r};
            }
            if (spot) break;
          }
          if (spot) break;
        }
        // Nothing free: an optional label is left out, any other takes the spot that covers the least of the others.
        if (!spot) {
          if (item.optional) continue;
          spot=best;
        }
        placed.push(spot.r);
        ctx.globalAlpha=item.alpha??1;
        if (item.pill) {
          const {x,y,w:bw,h:bh}=spot.r;
          ctx.beginPath();
          ctx.roundRect(x,y,bw,bh,bh/2);
          ctx.fillStyle="rgba(9,22,27,.94)";
          ctx.fill();
          ctx.strokeStyle=item.color;
          ctx.lineWidth=1;
          ctx.stroke();
        } else {
          ctx.lineWidth=2.6;
          ctx.strokeStyle="#0b1a20";
          ctx.strokeText(text,spot.x,spot.y,item.maxWidth);
        }
        ctx.fillStyle=item.color;
        ctx.fillText(text,spot.x,spot.y,item.maxWidth);
        ctx.globalAlpha=1;
      }
    }

    const current=run.steps[step];
    const xyz=(id)=>run.nodes[id].xyz;
    const stagePoint=(stage)=>steps.get(stage.id)??xyz(stage.at);
    // A branch step with drop:true stays red (other copies may still be delivered); else the run's drop step.
    const dropAt=PacketWalk.dropIndex(run), dropped=(i)=>i===dropAt||Boolean(run.steps[i]?.drop);
    const denied=dropped(step);
    // step.leg: the walk's legs (run.legs, e.g. before and after a firewall) each get a colour for the path they leave behind.
    const legColor=(leg)=>PacketWalk.legColor(run,leg)??"#458e7f";
    const paths=run.steps.map((stage,index) => {
      // The step this one continues from: step.from (a copy branching off an earlier step), else the one before.
      const prior=run.steps[PacketWalk.prior(run,index)];
      const destination=stagePoint(stage);
      const front=[destination[0],destination[1],xyz(stage.at)[2]+(sizes[stage.at]?.hd??1.35)+.02];
      // step.to: after the step the copy leaves through the device's front to that endpoint, as deliver does to "app".
      const out=stage.to?[front,xyz(stage.to)]:[];
      // step.from (an earlier step) only moves where the path starts, to that step's block; every rule below still applies.
      const branch=stage.from!==undefined&&run.steps.slice(0,index).some((s)=>s.id===stage.from);
      const path=(() => {
        // step.hop: the packet moves straight from the previous step's node to this one (a direct device link).
        if (stage.hop&&prior) return [stagePoint(prior),destination,...out];
        if (stage.id==="transit") return [stagePoint(prior),xyz(run.spine),stagePoint(run.steps[index+1])];
        // step.via: the packet crosses that node (e.g. a second spine) between the previous step and the next.
        if (stage.via&&prior) return [stagePoint(prior),xyz(stage.via),stagePoint(run.steps[index+1]??stage)];
        if (stage.id==="ingress") return [xyz("web"),[...destination.slice(0,2),xyz(stage.at)[2]+(sizes[stage.at]?.hd??1.35)+.02],destination];
        if (stage.id==="deliver") return [stagePoint(prior),destination,front,xyz(stage.to??"app")];
        // A branch: the copy moves straight from the step it left from to this one (and on to step.to).
        if (branch||prior?.at===stage.at) return [stagePoint(prior),destination,...out];
        return [destination,...out];
      })();
      // A later leg that crosses the same device again bends a little aside there, so both crossings stay visible.
      return stage.leg>1&&(stage.id==="transit"||stage.via)&&path.length>2?path.map((p,i)=>i&&i<path.length-1?[p[0]+.22*(stage.leg-1),p[1],p[2]+.22*(stage.leg-1)]:p):path;
    });

    // Floor grid: the sample's 16x10 grid, grown to cover larger fabrics.
    const all=Object.values(run.nodes).map((node)=>node.xyz);
    const gx=Math.max(8,Math.ceil(Math.max(...all.map(([x])=>Math.abs(x)))+3));
    const gz=Math.min(-5,Math.floor(Math.min(...all.map(([,,z])=>z))-2));
    for (let i=-gx;i<=gx;i++) {
      line([i,-1,gz],[i,-1,5],"#19363c");
      if (i>=gz&&i<=5) line([-gx,-1,i],[gx,-1,i],"#19363c");
    }
    const small=w<550, tagSize=showFabric?(small?8:12):13;
    if (showFabric) {
      // With compact leaves the mesh gets dense: their links are faint, so the open leaves' links
      // (and the packet path drawn over them) stand out.
      for (const [a,b,style] of run.links) {
        const down=[a,b].includes(run.unavailableSpine), faint=run.nodes[a]?.compact||run.nodes[b]?.compact;
        // A styled link ({kind:"peer", label}): a bonded pair link between two devices, drawn as a doubled
        // amber line with its label at the midpoint (EVPN: the vPC peer-link and the pair's VIP); toward a node with
        // an ember accent it takes that colour. A control-plane link ({kind:"control"}): thin, dashed and dim, so a
        // controller never looks like part of the data path (SD-WAN: the edges' sessions to vSmart).
        if (style?.kind==="control") { line(xyz(a),xyz(b),faint?"rgba(124,246,201,.12)":"rgba(124,246,201,.30)",1,[3,5]); continue; }
        // An STP-blocked link ({kind:"blocked"}, an alternate/blocking port): amber dashes and a ⊘ at its midpoint,
        // or, with style.at naming the end whose port blocks, next to that port (so links that cross keep their labels apart).
        if (style?.kind==="blocked") {
          const pa=xyz(a), pb=xyz(b), from=style.at===b?pb:pa, to=from===pa?pb:pa;
          const along=(t,up)=>{ const p=from.map((v,i)=>v+(to[i]-v)*t); return [p[0],p[1]+up,p[2]]; };
          line(pa,pb,"rgba(240,180,92,.7)",1.5,[5,5]);
          const near=style.at===a||style.at===b;
          put("⊘ "+(style.label??"blocked"),near?along(.3,.35):along(.5,.35),"#f0c27a",small?8:10,3,
            {alts:near?[along(.42,.35),along(.2,.35),along(.5,.35)]:[along(.5,.7)]});
          continue;
        }
        // A failed link ({kind:"down"}, e.g. MPLS fast reroute): broken red dashes and a ✕ at its midpoint.
        if (style?.kind==="down") {
          const pa=xyz(a), pb=xyz(b), mid=pa.map((v,i)=>(v+pb[i])/2);
          line(pa,pb,"rgba(240,106,106,.75)",1.6,[3,6]);
          put("✕ "+(style.label??"link down"),[mid[0],mid[1]+.35,mid[2]],"#f39b9b",small?8:10,3,{alts:[[mid[0],mid[1]+.7,mid[2]]]});
          continue;
        }
        // A radio link ({kind:"radio", label}, an endpoint on the air): cyan dots and three small wave arcs at the device
        // end, opening toward the endpoint. The label sits at the midpoint unless the endpoint's port label already says it.
        if (style?.kind==="radio") {
          const [pa,pb]=run.nodes[a]?.type==="Endpoint"||run.nodes[b]?.type!=="Endpoint"?[xyz(a),xyz(b)]:[xyz(b),xyz(a)];
          line(pa,pb,faint?"rgba(92,200,230,.25)":"rgba(92,200,230,.75)",1.4,[1.5,4]);
          const tip=project(pb.map((v,i)=>v+(pa[i]-v)*.12)), from=project(pa), dir=Math.atan2(from.y-tip.y,from.x-tip.x);
          ctx.strokeStyle=faint?"rgba(92,200,230,.3)":"rgba(92,200,230,.85)"; ctx.lineWidth=1.3;
          for (const r of [5,9,13]) { ctx.beginPath(); ctx.arc(tip.x,tip.y,r*Math.min(camera.zoom,2),dir-.55,dir+.55); ctx.stroke(); }
          if (style.label&&!faint&&!small&&![a,b].some((id)=>run.nodes[id]?.port===style.label)) {
            const mid=pa.map((v,i)=>(v+pb[i])/2);
            put(style.label,[mid[0],mid[1]+.3,mid[2]],"#8fdcf0",10,6,{alts:[[mid[0],mid[1]+.6,mid[2]]],optional:true,maxWidth:scale*3.8});
          }
          continue;
        }
        // A logical tunnel ({kind:"tunnel", label}, e.g. a control or data tunnel between two devices): a thin violet
        // dash-dot line lifted above the floor, label at its midpoint. Never the packet's path (transit, via and hop are).
        if (style?.kind==="tunnel") {
          const lift=.55, pa=xyz(a), pb=xyz(b), ua=[pa[0],pa[1]+lift,pa[2]], ub=[pb[0],pb[1]+lift,pb[2]];
          const color=down?"rgba(178,140,255,.25)":faint?"rgba(178,140,255,.22)":"rgba(178,140,255,.7)";
          line(ua,ub,color,1.1,[8,3,2,3]);
          for (const [p,u] of [[pa,ua],[pb,ub]]) line(p,u,color,1,[2,3]);
          if (style.label&&!faint&&!small) {
            const at=(t)=>[ua[0]+(ub[0]-ua[0])*t,ua[1]+.2,ua[2]+(ub[2]-ua[2])*t];
            put(style.label,at(.5),down?"#8d7aa8":"#cdb6ff",10,6,{alts:[at(.65),at(.35)],optional:true,maxWidth:scale*5});
          }
          continue;
        }
        if (style?.kind==="peer") {
          const [ax,ay,az]=xyz(a), [bx,by,bz]=xyz(b), accent=accents[run.nodes[a]?.accent]??accents[run.nodes[b]?.accent];
          const color=down?"#805361":faint?(accent?.faint??"rgba(214,168,92,.35)"):accent?.link??"#d6a85c";
          for (const dz of [-.09,.09]) line([ax,ay+.12,az+dz],[bx,by+.12,bz+dz],color,faint?1:1.6,down?[4,5]:[]);
          // Shown in full while the packet crosses this link (the current step and the one it continues from sit at its two ends).
          const before=run.steps[PacketWalk.prior(run,step)]?.at;
          const touches=[a,b].includes(current.at)&&[a,b].includes(before)&&current.at!==before;
          if (style.label&&!faint&&(!small||touches)) {
            const at=(t)=>[ax+(bx-ax)*t,ay+(by-ay)*t+.42,az+(bz-az)*t];
            put(style.label,at(.5),down?"#c98793":accent?.linkLabel??"#e9c88a",small?8:10,touches?4:6,
              {alts:[at(.68),at(.32),at(.8),at(.2)],optional:!touches,maxWidth:scale*6});
          }
          continue;
        }
        line(xyz(a),xyz(b),down?"#805361":faint?"rgba(70,105,114,.28)":"#466972",faint?1:1.4,down?[4,5]:[]);
      }
    }

    // A pipeline node's tray (node.accent "ember": a warm palette and a brick back wall, e.g. a firewall).
    function brick(x,y,z,hw,hd) {
      const face=z-hd+.165, mortar="rgba(255,159,67,.30)", y0=y-.2, y1=y+.32;
      for (const yy of [y-.03,y+.15]) line([x-hw+.19,yy,face],[x+hw-.19,yy,face],mortar);
      [[y0,y-.03,0],[y-.03,y+.15,.25],[y+.15,y1,0]].forEach(([lo,hi,shift]) => {
        for (let bx=x-hw+.45+shift;bx<x+hw-.25;bx+=.5) line([bx,lo,face],[bx,hi,face],mortar);
      });
    }
    // node.shape "cloud": a flat cloud of lobes (e.g. the internet); strokes first, then fills, so only the outline shows.
    function cloud([x,y,z],active) {
      const lobes=[[-.62,.05,.42],[-.2,-.2,.52],[.32,-.12,.5],[.7,.1,.38],[.05,.24,.45]].map((l)=>l.map((v)=>v*1.6));
      for (const [yy,fill,edge] of [[y-.32,"#10242b","#45707a"],[y,"#1d3a44",active?mint:"#6f9aa3"]]) {
        const rings=lobes.map(([dx,dz,r])=>Array.from({length:28},(_,i)=>{
          const a=i/28*Math.PI*2;
          return project([x+dx+Math.cos(a)*r,yy,z+dz+Math.sin(a)*r*.82]);
        }));
        for (const pass of [0,1]) for (const ring of rings) {
          ctx.beginPath();
          ring.forEach(({x:px,y:py},i)=>i?ctx.lineTo(px,py):ctx.moveTo(px,py));
          ctx.closePath();
          if (pass) { ctx.fillStyle=fill; ctx.fill(); }
          else { ctx.strokeStyle=edge; ctx.lineWidth=3; ctx.stroke(); }
        }
      }
    }
    for (const [id,node] of visible.sort(([,a],[,b])=>view(a.xyz).d-view(b.xyz).d)) {
      const [x,y,z]=node.xyz;
      const active=current.at===id, down=id===run.unavailableSpine;
      if (node.pipeline) {
        const {hw,hd}=sizes[id], accent=accents[node.accent], rim=accent?.edge??"#56737b", rail=accent?.rail??palettes.rail;
        box([x,y-.20,z],hw,hd,.35,accent?.chassis??palettes.chassis,active?mint:accent?.edge??"#53737b");
        box([x-hw+.10,y+.32,z],.08,hd,.52,rail,rim);
        box([x+hw-.10,y+.32,z],.08,hd,.52,rail,rim);
        box([x,y+.32,z-hd+.08],hw-.19,.08,.52,rail,rim);
        if (accent?.wall==="brick") brick(x,y,z,hw,hd);
        box([x,y-.06,z+hd-.08],hw-.19,.08,.17,rail,rim);
        for (const offset of [-1.95,-1.75,-1.55,-1.35,1.35,1.55,1.75,1.95]) {
          box([x+offset*hw/2.62,y-.048,z+hd+.01],.061,.035,.055,accent?.stud??palettes.node,accent?.studEdge??"#719299");
        }
        // One band of rows per leg: a thin tab in the leg's colour on the tray's left edge.
        for (const band of bands[id]??[]) {
          const c=legColor(band.leg), tint=c+"2e";
          box([x,y-.03,band.z],hw-.3,band.hd,.02,[tint,tint,tint],c+"66");
          box([x-hw+.3,y-.01,band.z],.07,band.hd,.04,[c,c,c],c);
        }
      } else if (node.compact) {
        box([x,y-.12,z],.98,.42,.3,palettes.compact,active?mint:"#3a5359");
      } else if (node.shape==="cloud") {
        cloud(node.xyz,active);
      } else {
        box(node.xyz,node.type==="Endpoint"?.82:1.04,.47,.47,
          down?palettes.down:active?palettes.active:palettes.node,active?mint:"#53737b");
      }
    }

    paths.slice(0,step+1).forEach((path,index) => {
      const stage=run.steps[index];
      if (!showFabric && stage.at!==camera.target) return;
      // A branch dropped earlier keeps a dim red path, so the copies that died stay visible beside the delivered ones.
      const color=index===step?(denied?red:mint):dropped(index)?"#b0565c":stage.leg?legColor(stage.leg):"#458e7f";
      for (let i=1;i<path.length;i++) line(path[i-1],path[i],color,index===step?2.7:stage.leg?(small?2:1.7):1.35);
    });

    // Blocks first, for every node; their labels go into the queue, so a block in front never covers a label.
    for (const [id,node] of visible) {
      if (!node.pipeline) continue;
      const entries=layout[id].slice().sort((a,b)=>view(a.xyz).d-view(b.xyz).d);
      for (const {stage,xyz:point,index,hw,hd} of entries) {
        const isCurrent=index===step;
        const palette=isCurrent?(denied?palettes.blocked:palettes.active):
          index>=0&&index<step?(dropped(index)?palettes.blocked:palettes.done):palettes.step;
        const faces=box(point,hw,hd,.34,palette,isCurrent?(denied?red:mint):"#537981");
        if (index>=0) hitRegions.push(...faces.map((corners)=>({index,corners})));
        const [cx,cy,cz]=point;
        if (!showFabric || !small || isCurrent) {
          put(stage.label,[cx,cy+.06,cz],isCurrent?(denied?red:mint):"#ccdedf",showFabric?(small?8:10):14,isCurrent?0:1,
            {force:true,maxWidth:scale*Math.max(hw*1.76,node.size==="slim"?1.5:1.45)});
        }
      }
    }

    for (const [id,node] of visible) {
      const [x,y,z]=node.xyz;
      if (node.pipeline) {
        const {hw,hd}=sizes[id];
        // node.tag: a short role under the name (e.g. "service").
        if (node.tag) put(node.tag.toUpperCase(),[x,y-.22,z+hd+.42],"#8fb7c9",small?7:9,3,{optional:true,maxWidth:scale*hw*1.6});
        put(node.label,[x,y+.02,z+hd+.16],current.at===id?mint:accents[node.accent]?.label??"#e3faf4",tagSize,current.at===id?1:2,{maxWidth:scale*hw*1.87});
        // step.badge {text, tone: permit|deny|rewrite}: a verdict pinned above the device once the packet has reached that step.
        const tones={permit:mint,deny:red,rewrite:"#f0b48c"};
        layout[id].filter(({stage,index})=>stage.badge&&index>=0&&(index<step||(index===step&&position>=.6)))
          .forEach(({stage,index},k)=>put(stage.badge.text,[x,y+1.0+k*.48,z],tones[stage.badge.tone]??"#ccdedf",small?8:10,1,
            {pill:true,alpha:index===step?1:.8,maxWidth:small?scale*4:scale*5.2}));
      } else if (node.compact) {
        // A device the walk does not use: its name gives way where the diagram is crowded.
        put(node.label,[x,y-.08,z+.1],"#8ca7ab",showFabric?(small?7:10):13,3,{maxWidth:scale*2.3,optional:true});
      } else {
        const name=(id==="app"?run.host:node.label)+(id===run.unavailableSpine?" · down":"");
        const color=id===run.unavailableSpine?red:"#e3faf4", width=scale*(node.type==="Endpoint"?3.0:2.6);
        // A long "A → B" name takes two lines.
        const [first,second]=name.split(" → ");
        const lift=node.shape==="cloud"?.12:.23;
        put(first,[x,y+lift,z-(second?.18:0)],color,tagSize,3,{maxWidth:node.type==="Endpoint"?width:scale*4.4});
        if (second) put("→ "+second,[x,y+lift,z+.22],color,small?7:10,3,{maxWidth:width});
        // The leaf port and VLAN, on the access link a third of the way from the endpoint to its leaf.
        const leaf=node.port&&run.links.find(([a])=>a===id)?.[1];
        if (leaf) {
          const [lx,ly,lz]=xyz(leaf), at=(t)=>[x+(lx-x)*t,y+(ly-y)*t,z+(lz-z)*t];
          const onPort=(id==="web"&&current.id==="ingress")||id===(current.to??(current.id==="deliver"?"app":null));
          if (!small||onPort) put(node.port,at(.36),onPort?mint:"#9fc3bd",showFabric?(small?8:10):12,onPort?2:5,
            {alts:[at(.5),at(.22),at(.62),at(.12)],optional:!onPort,maxWidth:scale*3.8});
        }
      }
    }
    // The packet's place on its path: labels keep clear of it.
    const showPacket=showFabric || current.at===camera.target;
    let px=0, py=0;
    if (showPacket) {
      const points=paths[step].map(([x,y,z])=>project([x,y+.27,z]));
      const lengths=points.slice(1).map((p,i)=>Math.hypot(p.x-points[i].x,p.y-points[i].y));
      let remaining=lengths.reduce((total,length)=>total+length,0)*position;
      let i=0;
      while (i<lengths.length-1 && remaining>lengths[i]) remaining-=lengths[i++];
      const a=points[i], b=points[i+1]??a, t=lengths[i]?remaining/lengths[i]:0;
      px=a.x+(b.x-a.x)*t; py=a.y+(b.y-a.y)*t;
    }
    flush(showPacket?[{x:px-9,y:py-7,w:18,h:14}]:[]);

    if (showPacket) {
      // The packet is always an intense red with a hot core; drops are still marked by the red path,
      // the red policy block, and the DROP label.
      ctx.save();
      ctx.shadowColor=packetRed;
      ctx.shadowBlur=22;
      ctx.fillStyle=packetRed;
      ctx.fillRect(px-6,py-4.5,12,9);
      // A thin light outline keeps the packet readable on red surfaces, such as a blocked policy block.
      ctx.shadowBlur=0;
      ctx.strokeStyle="rgba(255,255,255,.85)";
      ctx.lineWidth=1;
      ctx.strokeRect(px-6.5,py-5,13,10);
      ctx.shadowBlur=8;
      ctx.fillStyle=packetCore;
      ctx.fillRect(px-2.5,py-1.5,5,3);
      ctx.restore();
      if (denied && position>=.98) label("DROP",stagePoint(current).map((n,i)=>i===1?n+.58:n),red,12,80);
    }
  }

  return {draw,
    focus:(target)=>{camera.target=target; unzoom();},
    reset:()=>{Object.assign(camera,{yaw:-.14,pitch:.65}); unzoom();},
    // Buttons zoom around the centre of the view; returns the new zoom so the caller can disable buttons at a limit.
    zoom:(f)=>{zoomAt(f,canvas.clientWidth/2,(canvas.clientHeight-bottomInset)/2); return camera.zoom;},
    // Pixels at the bottom of the canvas hidden by a docked overlay; layout coordinates do not change.
    inset:(px)=>{bottomInset=Math.max(0,Number(px)||0);},
    zoomLimits};
}

if (typeof module!=="undefined") module.exports=createScene;
