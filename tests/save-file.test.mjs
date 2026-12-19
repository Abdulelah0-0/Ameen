import test from "node:test";
import assert from "node:assert/strict";
import { attachExportPort, saveFile } from "../app/save-file.ts";

test("Android export waits for each chunk and handles cancellation and errors", async (t) => {
  globalThis.location = { origin: "https://appassets.androidplatform.net" };
  t.after(() => { delete globalThis.location; });
  const bytes = Buffer.from("نص عربي 🛡".repeat(14000));
  const blob = new Blob([bytes]);
  const chunks = [];
  let response = "next";
  const port = {
    postMessage(message) {
      const reply = message === "end" ? "saved" : response;
      if (message.startsWith("data:")) chunks.push(Buffer.from(message.slice(5), "base64"));
      queueMicrotask(() => port.onmessage({ data: reply }));
    },
    close() {}
  };
  attachExportPort(port);
  const pending = saveFile(blob, "backup.ameen");
  await assert.rejects(saveFile(blob, "concurrent.ameen"));
  assert.equal(await pending, true);
  assert.ok(chunks.length > 1);
  assert.deepEqual(Buffer.concat(chunks), bytes);
  response = "cancel";
  assert.equal(await saveFile(blob, "cancel.ameen"), false);
  response = "error";
  await assert.rejects(saveFile(blob, "failed.ameen"));
  response = "saved";
  await assert.rejects(saveFile(blob, "incomplete.ameen"));
});
