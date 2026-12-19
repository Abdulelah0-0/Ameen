import assert from "node:assert/strict";
import test from "node:test";
import { preview } from "vite";

test("renders the release home page in the Workers preview", { timeout: 45_000 }, async (context) => {
  const server = await preview({ preview: { host: "127.0.0.1", port: 0 } });
  context.after(() => server.close());
  const address = server.httpServer.address();
  assert.ok(address && typeof address !== "string");
  const response = await fetch("http://127.0.0.1:" + address.port + "/", {
    headers: { accept: "text/html", connection: "close" },
    signal: AbortSignal.timeout(15_000),
  });

  assert.equal(response.status, 200);
  assert.match(
    response.headers.get("content-type") ?? "",
    /^text\/html\b/i,
  );
  const html = await response.text();
  assert.match(html, /<html\b[^>]*\blang="ar"[^>]*\bdir="rtl"/i);
  assert.match(html, /<title>أمين \| حماية المعلومات الشخصية<\/title>/);
  assert.match(html, /v1\.0\.0/);
  assert.match(html, /التنقل السريع/);
  assert.doesNotMatch(html, /نسخة تجريبية/);
  assert.match(html, /rel="manifest" href="\/manifest\.webmanifest"/);
  assert.doesNotMatch(html, /name="codex-preview"/);
  const csp = response.headers.get("content-security-policy") ?? "";
  const scriptPolicy = csp.match(/(?:^|; )script-src [^;]+/)?.[0] ?? "";
  const nonce = scriptPolicy.match(/'nonce-([^']+)'/)?.[1];
  assert.ok(nonce, "script-src supplies a nonce");
  assert.doesNotMatch(scriptPolicy, /unsafe-inline/);
  const inlineScripts = [...html.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/gi)]
    .filter(([, attributes, body]) => !/\bsrc=/.test(attributes) && body.trim());
  assert.ok(inlineScripts.length, "the page has inline hydration scripts");
  for (const [, attributes] of inlineScripts) assert.ok(attributes.includes('nonce="' + nonce + '"'));
});
