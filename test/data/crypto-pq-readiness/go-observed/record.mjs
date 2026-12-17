import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
const [root, input, output] = process.argv.slice(2);
const { applyEffectiveKeyExchange } = await import(pathToFileURL(`${root}/lib/inventory/tlsKeyExchange.js`).href);
const bom = JSON.parse(readFileSync(input, "utf8"));
bom.services = [
  { "bom-ref": "service/tls-client/api.example.test:443", name: "api.example.test:443",
    properties: [
      { name: "cdx:crypto:tls:pqOutcome", value: "not-offered" },
      { name: "cdx:crypto:tls:negotiatedGroup", value: "x25519" },
    ] },
];
bom.components.push({ type: "library", name: "stack", version: "1.0.0", "bom-ref": "pkg:golang/example.com/stack@1.0.0", purl: "pkg:golang/example.com/stack@1.0.0",
  properties: [{ name: "cdx:crypto:tls:defaultKeyExchange", value: "classical" }] });
for (const c of bom.components) {
  if (c.name === "TLS") {
    c.properties = [...(c.properties || []), { name: "cdx:crypto:tls:configuredHybridPq", value: "true" }];
  }
}
applyEffectiveKeyExchange(bom);
writeFileSync(output, JSON.stringify(bom, null, 2) + "\n");
