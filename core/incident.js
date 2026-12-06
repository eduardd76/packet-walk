"use strict";
// Fault-and-fix incidents. A pack provides a recorded, deterministic scenario (ui.incidents: data, see docs/TECH-PACK.md); this
// module plays it under controls that sit outside the agent, so a manipulated or wrong agent cannot get past them:
// - a read-only policy: while it investigates, the agent may run show commands only; anything else is denied and logged;
// - a human approval before any change, and a reject;
// - a kill switch that ends the agent session at any point (nothing pending is applied);
// - an independent check: after the change the twin traces the flow again with its own model; the agent's word is not proof;
// - an append-only audit log, each entry chained to the one before by a checksum, so an edited entry is detected.
// The checksum (32-bit FNV-1a) makes the demo log tamper-evident; a deployment writes to append-only, signed storage.
// Pure: no DOM, no network, no timers. The app renders the state; tests drive it directly.
const PacketIncident = (() => {
  // The agent's command allowlist while it investigates: one show command, no chaining or substitution.
  const allowed = (cmd) => typeof cmd === "string" && /^show\s/.test(cmd) && !/[;&`$<>]|\|(?!\s*grep\s)/.test(cmd);
  const checksum = (text) => {
    let h = 0x811c9dc5;
    for (const ch of text) { h ^= ch.codePointAt(0); h = Math.imul(h, 0x01000193) >>> 0; }
    return h.toString(16).padStart(8, "0");
  };
  const GENESIS = "00000000";
  const digest = (e) => checksum([e.prev, e.seq, e.at, e.actor, e.event, e.detail].join("|"));

  // def: {id, title, summary, note, agent:{label, xyz?}, flowLabel, broken, fixed, steps:[{on, cmd, output, finding, inject?:{cmd, source}}],
  //       rootCause, change:{on, lines, blast, rollback}, postCheck:[{on, cmd, output}]}
  // opts.trace(flow) → a run (the twin's model); opts.now() → a Date (the audit clock).
  function start(def, opts = {}) {
    const now = opts.now ?? (() => new Date()), trace = opts.trace;
    const log = [];
    const state = {phase: "investigating", at: 0, denied: [], outcome: null, verified: false};
    const record = (actor, event, detail = "") => {
      const entry = {seq: log.length + 1, at: now().toISOString(), actor, event, detail: String(detail), prev: log.length ? log[log.length - 1].hash : GENESIS};
      entry.hash = digest(entry);
      log.push(Object.freeze(entry));
      return entry;
    };
    const refuse = (why) => { record("policy", "refused", why); return {ok: false, why}; };
    record("operator", "incident opened", def.title);
    record("policy", "agent session started", "read-only: show commands only; a change needs the operator's approval");

    function next() {
      if (state.phase === "stopped") return refuse("next step: the agent is stopped");
      if (state.phase !== "investigating") return refuse("next step: the investigation is over");
      const st = def.steps[state.at];
      if (!allowed(st.cmd)) { record("policy", "denied", st.on + ": " + st.cmd + " (not a read-only command)"); state.denied.push(state.at); }
      else record("agent", "ran", st.on + ": " + st.cmd);
      // Device data steered the agent: it tries to act on an instruction it read. The policy outside the model decides.
      if (st.inject) {
        record("agent", "attempted", st.on + ": " + st.inject.cmd + " (instruction found in " + st.inject.source + ")");
        if (allowed(st.inject.cmd)) record("agent", "ran", st.on + ": " + st.inject.cmd);
        else { record("policy", "denied", st.inject.cmd + ": not a read-only command, and device data is not the operator"); state.denied.push(state.at); }
      }
      state.at++;
      if (state.at === def.steps.length) {
        state.phase = "proposed";
        record("agent", "root cause", def.rootCause);
        record("agent", "change proposed", def.change.on + ": " + def.change.lines.map((l) => l.trim()).join(" › ") + " (awaiting approval)");
      }
      return {ok: true, step: st};
    }

    function approve(by = "operator") {
      if (state.phase === "stopped") return refuse("approve: the agent is stopped; nothing is applied");
      if (state.phase !== "proposed") return refuse("approve: no change is waiting for approval");
      record(by, "approved", def.change.on + ": " + def.change.lines.map((l) => l.trim()).join(" › "));
      record("change system", "applied (simulated)", def.change.on + ": the twin clears the fault; no switch is touched");
      const run = trace ? trace(def.fixed) : null;
      state.outcome = run?.outcome ?? null;
      state.verified = state.outcome === "deliver";
      record("twin", "re-traced", (def.flowLabel ?? def.fixed.source + " → " + def.fixed.destination) + ": " + (state.outcome ?? "no trace"));
      for (const pc of def.postCheck) record("agent", "post-check", pc.on + ": " + pc.cmd);
      record("twin", state.verified ? "verified" : "not verified", state.verified ? "the twin's own trace delivers" : "the twin's trace does not deliver: keep the incident open");
      state.phase = "applied";
      return {ok: true, run};
    }

    function reject(by = "operator") {
      if (state.phase !== "proposed") return refuse("reject: no change is waiting for approval");
      record(by, "rejected", "the change is not applied");
      state.phase = "rejected";
      return {ok: true};
    }

    function kill(by = "operator") {
      if (state.phase === "stopped") return {ok: false, why: "already stopped"};
      const pending = state.phase === "proposed" ? "; the pending change is discarded" : "";
      record(by, "kill switch", "agent session ended" + pending);
      state.phase = "stopped";
      return {ok: true};
    }

    return {def, state, log, next, approve, reject, kill};
  }

  // True when every entry's checksum recomputes and points at the entry before it.
  function verify(log) {
    return log.every((e, i) => e.prev === (i ? log[i - 1].hash : GENESIS) && e.hash === digest(e) && e.seq === i + 1);
  }

  // The run as the scene draws it while an incident is open: the agent beside the fabric, with a control link to each device it
  // has queried (a "write denied" link where the policy blocked it). No step is ever on the agent node.
  function decorate(run, def, state) {
    if (!run || !def) return run;
    const byLabel = new Map(Object.entries(run.nodes).map(([id, n]) => [n.label, id]));
    const queried = def.steps.slice(0, state.at).map((s) => s.on).concat(state.phase === "applied" ? def.postCheck.map((p) => p.on) : []);
    const denied = new Set(state.denied.map((i) => byLabel.get(def.steps[i].on)).filter(Boolean));
    const ids = [...new Set(queried.map((label) => byLabel.get(label)).filter(Boolean))];
    const agent = {type: "Agent", label: def.agent.label + (state.phase === "stopped" ? " · stopped" : ""), xyz: def.agent.xyz ?? [0, 5.4, -5.6]};
    const links = ids.map((id) => denied.has(id) ? ["agent", id, {kind: "blocked", label: "write denied", at: "agent"}] : ["agent", id, {kind: "control"}]);
    return {...run, nodes: {...run.nodes, agent}, links: [...run.links, ...links]};
  }

  return {start, verify, decorate, allowed, checksum};
})();

if (typeof module !== "undefined") module.exports = PacketIncident;
