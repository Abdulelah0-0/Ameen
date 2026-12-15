import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const source = readFileSync(new URL("../public/sw.js", import.meta.url), "utf8");
const origin = "https://ameen.example.test";

function worker(fetch) {
  const handlers = new Map();
  const stored = new Map([["/", new Response("offline page", { headers: { "Content-Type": "text/html" } })]]);
  runInNewContext(source, {
    Response, URL, fetch,
    self: { location: { origin }, addEventListener: (event, fn) => handlers.set(event, fn) },
    caches: { open: async () => ({
      match: async (request) => stored.get(request.url ?? request),
      put: async (request, response) => { stored.set(request.url, response); },
    }) },
  });
  return {
    stored,
    request(path, mode, destination) {
      let response;
      handlers.get("fetch")({
        request: { method: "GET", url: origin + path, mode, destination },
        respondWith: (value) => { response = value; },
      });
      return response;
    },
  };
}

test("offline navigation falls back to HTML and missing scripts return a network error", async () => {
  const sw = worker(async () => { throw new Error("offline"); });
  assert.match((await sw.request("/route", "navigate", "document")).headers.get("content-type"), /text\/html/);
  assert.equal((await sw.request("/assets/client.js", "cors", "script")).type, "error");
});

test("only successful cacheable requests populate the cache", async () => {
  const sw = worker(async ({ url }) => {
    if (url.endsWith("missing.css")) return new Response("missing", { status: 404 });
    if (url.endsWith("private.css")) return new Response("private", { headers: { "cache-control": "no-store" } });
    return new Response("body {}");
  });
  assert.equal((await sw.request("/missing.css", "cors", "style")).status, 404);
  await sw.request("/private.css", "cors", "style");
  await sw.request("/format.css", "cors", "style");
  assert.deepEqual([...sw.stored.keys()], ["/", origin + "/format.css"]);
  assert.equal(sw.request("/api", "cors", ""), undefined);
});
