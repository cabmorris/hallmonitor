// Writes samples.json: requests signed by Cloudflare's web-bot-auth library.
// The samples are committed, so CI does not run this. To run it again:
//
//   npm install --ignore-scripts web-bot-auth@0.3.0
//   node generate.mjs > samples.json
//
// Each run makes new keys. The private keys are discarded.
import { generateNonce, sign } from "web-bot-auth";
import { signerFromJWK } from "web-bot-auth/crypto";

const created = new Date(1800000000 * 1000);
const expires = new Date(created.getTime() + 300_000);
const agent = "https://agent.example/keys.json";

async function newKey(algorithm) {
  const pair = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
  const [priv, pub] = await Promise.all(
    [pair.privateKey, pair.publicKey].map((k) => crypto.subtle.exportKey("jwk", k)),
  );
  return { priv, pub: Object.fromEntries(["kty", "crv", "x", "n", "e"].filter((m) => m in pub).map((m) => [m, pub[m]])) };
}

const ed25519 = await newKey("Ed25519");
const rsa = await newKey({
  name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-512",
});

const cases = [
  { name: "ed25519", key: ed25519, options: {} },
  { name: "rsa-pss-sha512", key: rsa, options: {} },
  { name: "ed25519 legacy header", key: ed25519, legacy: true, options: {} },
  { name: "rsa-pss-sha512 legacy header", key: rsa, legacy: true, options: {} },
  { name: "target URI", key: ed25519, options: { target: "@target-uri" } },
  { name: "nonce and label", key: ed25519, label: "agent-2", options: { nonce: generateNonce() } },
  {
    name: "additional components", key: ed25519, method: "POST",
    headers: { "Content-Type": "application/json", "X-Note": "a,  b" },
    options: { additionalComponents: ["@method", "@path", "@query", "content-type", "x-note"] },
  },
];

const samples = [];
for (const c of cases) {
  const label = c.label ?? "sig1";
  const url = "https://site.example/a%20b/c?q=x+y&r=%C3%A9";
  const headers = { ...c.headers, "Signature-Agent": c.legacy ? `"${agent}"` : `${label}="${agent}"` };
  const method = c.method ?? "GET";
  const fields = await sign(new Request(url, { method, headers }), {
    signer: await signerFromJWK(c.key.priv), created, expires, label, ...c.options,
  });
  samples.push({
    name: c.name, method, url,
    headers: { ...headers, "Signature-Input": fields.signatureInput, Signature: fields.signature },
  });
}
console.log(JSON.stringify({
  source: "npm web-bot-auth@0.3.0", created: created.getTime() / 1000, agent,
  jwks: { keys: [ed25519.pub, rsa.pub] }, samples,
}, null, 2));
