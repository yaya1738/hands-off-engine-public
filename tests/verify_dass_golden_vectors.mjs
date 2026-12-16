import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";

const vector = JSON.parse(readFileSync(new URL("./dass_golden_vectors.json", import.meta.url), "utf8"));
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map(k => [k, canonical(value[k])]));
  }
  return value;
}
const bytes = Buffer.from(JSON.stringify(canonical(vector.value)), "utf8");
assert.equal(bytes.toString("utf8"), vector.canonical_utf8);
assert.equal(createHash("sha256").update(bytes).digest("hex"), vector.sha256);
const domain = Buffer.from(vector.domain_base64, "base64");
const publicKey = createPublicKey({
  key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(vector.public_key_base64, "base64")]),
  format: "der",
  type: "spki",
});
assert.equal(verify(null, Buffer.concat([domain, bytes]), publicKey, Buffer.from(vector.signature_base64, "base64")), true);
process.stdout.write("DASS golden vector: canonical UTF-8, SHA-256, Ed25519 PASS\n");
