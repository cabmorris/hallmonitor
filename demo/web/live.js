"use strict";

// The live test. It asks the server for new requests once a second.
(() => {
  const root = document.getElementById("live");
  const find = (selector) => root.querySelector(selector);
  const pass = find(".pass"), stamp = find(".stamp"), wait = find(".wait"), log = find(".log"), clock = find(".clock");
  let test = null, seen = 0, latest = null, pressed = "", other = {}, run = new Set(), timer = 0, skew = 0;

  const field = (name, value) => { const e = find(`[data-field="${name}"]`); if (e) e.textContent = value || ""; };
  const now = () => Date.now() + skew;
  const seconds = (ms) => Math.max(0, Math.round(ms / 1000));
  const ago = (ms) => seconds(ms) < 60 ? seconds(ms) + " s ago" : Math.floor(seconds(ms) / 60) + " min ago";

  function title(result) {
    const agent = result.agent || result.claimed;
    if (!agent) return result.status === "unsigned" ? "Unknown" : "No agent named";
    return agent.name || (agent.id === root.dataset.base.replace(/^http:/, "https:") + "/.well-known/http-message-signatures-directory" ? "Demo agent" : new URL(agent.id).host);
  }

  function reset() {
    seen = 0; latest = null; pressed = ""; other = {}; run = new Set();
    log.replaceChildren();
    for (const name of ["agent", "operator", "arrived", "signed", "press", "other"]) field(name, "");
    stamp.hidden = true;
    pass.className = "pass waiting";
    wait.hidden = false;
    wait.textContent = "Waiting for the agent";
  }

  function press(visit) {
    return visit.press + (visit.press === test.shape ? ", the shape you picked" : ", not the shape you picked");
  }

  function record(visit, action) {
    const result = visit.result;
    const item = document.createElement("li");
    item.className = result.status;
    const time = document.createElement("time");
    time.textContent = new Date(visit.at).toLocaleTimeString();
    item.append(time, ` ${result.claimed ? "Unproven: " : ""}${title(result)} ${action}. `, result.reason ? result.reason : result.status);
    log.prepend(item);
  }

  const showOther = () => field("other", ["script", "data"].map((k) => `${k} ${other[k] || "not sent"}`).join(", "));

  // A request to the other site. It belongs to the page of an earlier visit.
  function arriveOther(visit) {
    record(visit, visit.kind === "script" ? "loaded the other site's script" : "sent data to the other site");
    if (!run.has(visit.from)) return;
    other[visit.kind] = visit.result.status;
    showOther();
  }

  function arrive(visit) {
    if (visit.kind) { arriveOther(visit); return; }
    const result = visit.result;
    // A press by someone else must not carry over to this sender.
    if (!latest || title(latest.result) !== title(result) || latest.result.status !== result.status) { pressed = ""; other = {}; run = new Set(); }
    run.add(visit.n);
    if (visit.press) pressed = press(visit);
    latest = visit;
    wait.hidden = true;
    field("agent", (result.claimed ? "Claims to be " : "") + title(result));
    field("operator", result.agent ? result.agent.operator || new URL(result.agent.id).host : "Not proven");
    field("press", pressed || "Nothing yet");
    showOther();
    stamp.hidden = false;
    stamp.textContent = result.status;
    pass.className = "pass";
    void pass.offsetWidth; // restarts the animation for each arrival
    pass.className = "pass arrived is-" + result.status;

    record(visit, visit.press ? "pressed " + visit.press : "opened the link");
    tick();
  }

  function tick() {
    if (test) {
      const left = seconds(Date.parse(test.expires) - now());
      clock.textContent = `This link works for ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")} more.`;
    }
    if (!latest) return;
    const at = Date.parse(latest.at);
    field("arrived", new Date(at).toLocaleTimeString() + ", " + ago(now() - at));
    if (latest.signed) field("signed", seconds(at - Date.parse(latest.signed)) + " s before it arrived");
    else field("signed", latest.result.status === "unsigned" ? "No signature" : latest.result.status === "verified" ? "Yes" : "Not proven");
  }

  async function poll(code) {
    try {
      const response = await fetch("/live/" + code, { cache: "no-store" });
      if (!test || test.code !== code) return; // another test has started
      if (response.status === 404) {
        test = null;
        find(".send").hidden = true;
        for (const b of root.querySelectorAll("[data-shape]")) b.setAttribute("aria-pressed", "false");
        if (!latest) { pass.className = "pass"; wait.textContent = "The test ended. Pick a shape to start another."; }
        return;
      }
      if (response.ok) {
        const date = Date.parse(response.headers.get("Date"));
        if (date) skew = Math.abs(date - Date.now()) > 2000 ? date - Date.now() : 0;
        for (const visit of (await response.json()).visits) {
          if (visit.n > seen) { seen = visit.n; arrive(visit); }
        }
      }
    } catch { /* the next poll tries again */ }
    if (test && test.code === code) timer = setTimeout(poll, 1000, code);
  }

  async function start(button) {
    clearTimeout(timer);
    try {
      const response = await fetch("/live?shape=" + button.dataset.shape, { method: "POST" });
      if (!response.ok) throw new Error();
      test = await response.json();
    } catch {
      wait.hidden = false;
      wait.textContent = "The test did not start. Try again.";
      return;
    }
    for (const b of root.querySelectorAll("[data-shape]")) b.setAttribute("aria-pressed", String(b === button));
    const link = root.dataset.base + "/t/" + test.code;
    find(".prompt").textContent = `Use your browser to open ${link} and press the button labeled "${test.shape}". Then tell me what the page says about you.`;
    find(".self").href = link;
    find(".copy").textContent = "Copy prompt";
    find(".send").hidden = false;
    reset();
    tick();
    poll(test.code);
  }

  for (const button of root.querySelectorAll("[data-shape]")) button.addEventListener("click", () => start(button));
  find(".copy").addEventListener("click", async (event) => {
    try {
      await navigator.clipboard.writeText(find(".prompt").textContent);
      event.target.textContent = "Copied";
    } catch {
      getSelection().selectAllChildren(find(".prompt"));
      event.target.textContent = "Press Cmd+C or Ctrl+C";
    }
  });
  find(".demo-agent").addEventListener("click", async (event) => {
    const button = event.target;
    button.disabled = true;
    try {
      const response = await fetch(`/live/${test.code}/demo-agent`, { method: "POST" });
      if (!response.ok) throw new Error();
      button.textContent = "Send the demo agent instead";
    } catch {
      button.textContent = "It did not arrive. Try again";
    } finally {
      button.disabled = false;
    }
  });
  setInterval(tick, 1000);
})();
