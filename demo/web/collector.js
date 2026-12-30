"use strict";

// The agent's page loads this from another origin. It sends fixed text back to
// that origin and reads nothing about the browser.
fetch(new URL("data", document.currentScript.src), { method: "POST", mode: "no-cors", credentials: "omit", body: "demo" });
