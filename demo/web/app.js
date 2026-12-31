"use strict";

// The headers that the sidecar sets for the same result.
function headers(result) {
  const agent = result.agent || {};
  return [
    ["Hallmonitor-Status", result.status],
    ["Hallmonitor-Method", result.method],
    ["Hallmonitor-Reason", result.reason],
    ["Hallmonitor-Agent-Id", agent.id],
    ["Hallmonitor-Agent-Name", agent.name],
    ["Hallmonitor-Agent-Operator", agent.operator],
    ["Hallmonitor-Agent-Listed", result.agent ? String(agent.listed) : ""],
    ["Hallmonitor-Claimed-Agent-Id", result.claimed ? result.claimed.id : ""],
  ].map(([name, value]) => (name + ": " + (value || "")).trimEnd()).join("\n");
}

function element(tag, className, text) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  if (text !== undefined) e.textContent = text;
  return e;
}

function sender(result) {
  if (result.status === "verified") {
    return (result.method === "published-ip" ? "Sent from an address of " : "Signed by ") + result.agent.id;
  }
  if (result.status === "unverified") {
    return result.claimed ? "Claims to be " + result.claimed.id + ". Not proven." : "Signed, but it names no agent.";
  }
  return "Sender unknown.";
}

function show(slip, result) {
  const known = ["verified", "unverified", "unknown"].includes(result.status);
  slip.replaceChildren(
    element("p", "status " + (known ? result.status : ""), result.status),
    element("p", "sender", sender(result)),
    element("h3", "", "Result"),
    element("pre", "", JSON.stringify(result, null, 2)),
    element("h3", "", "Headers the sidecar sets"),
    element("pre", "", headers(result)),
  );
}

async function check(section) {
  const slip = section.querySelector(".slip");
  const button = section.querySelector("button");
  button.disabled = true;
  slip.setAttribute("aria-busy", "true");
  try {
    const response = await fetch(section.dataset.path, { method: section.dataset.method, cache: "no-store" });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error);
    show(slip, body);
  } catch (error) {
    slip.replaceChildren(element("p", "sender", "The check did not finish. Try again."));
  } finally {
    button.disabled = false;
    slip.removeAttribute("aria-busy");
  }
}

for (const section of document.querySelectorAll("section[data-path]")) {
  section.querySelector("button").addEventListener("click", () => check(section));
  if ("auto" in section.dataset) check(section);
  else section.querySelector(".slip").append(element("p", "sender", "No request sent yet."));
}
