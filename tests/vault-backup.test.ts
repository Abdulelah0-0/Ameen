import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { beforeEach, test } from "node:test";
import { IDBFactory, IDBObjectStore } from "fake-indexeddb";
import {
  addNoteToVault, changeVaultPassword, decryptVaultItem, exportVaultBackup, importVaultBackup,
  listVaultItems, loadPersonalRecords, savePersonalRecord, unlockOrCreateVault, vaultExists,
} from "../app/security.ts";

const originalPhrase = "فهرس تجريبي لاختبار استعادة الخزنة";
const replacementPhrase = "عبارة تجريبية لاختبار تدوير المفتاح";

function useEmptyProfile() {
  const entries = new Map<string, string>();
  Object.defineProperties(globalThis, {
    window: { configurable: true, value: {} },
    indexedDB: { configurable: true, value: new IDBFactory() },
    localStorage: { configurable: true, value: {
      getItem: (key: string) => entries.get(key) ?? null,
      setItem: (key: string, value: string) => { entries.set(key, value); },
      removeItem: (key: string) => { entries.delete(key); },
    } },
  });
}

beforeEach(useEmptyProfile);

async function demoBackup() {
  const { key } = await unlockOrCreateVault(originalPhrase);
  await addNoteToVault("ملاحظة الاختبار", "عينة نصية", key);
  await savePersonalRecord({ category: "أخرى", classification: "شخصي", label: "تجريبي", value: "سجل وهمي" }, key);
  return { key, file: new File([await exportVaultBackup(key)], "demo.ameen") };
}

test("restores an authenticated backup in a fresh browser profile", async () => {
  const { file } = await demoBackup();
  useEmptyProfile();
  assert.equal(await vaultExists(), false);
  assert.equal(await importVaultBackup(file, originalPhrase), 1);
  assert.equal(await vaultExists(), true);
  const { key } = await unlockOrCreateVault(originalPhrase);
  const [item] = await listVaultItems(key);
  assert.equal(item.name, "ملاحظة الاختبار");
  const result = await decryptVaultItem(item, key);
  assert.equal(result.integrity, true);
  assert.equal(new TextDecoder().decode(result.data), "عينة نصية");
  assert.equal((await loadPersonalRecords(key))[0].value, "سجل وهمي");
});

test("wrong passphrase and unreadable backups preserve the current vault", async () => {
  const { key, file } = await demoBackup();
  await addNoteToVault("ملاحظة بعد التصدير", "تبقى موجودة", key);
  await assert.rejects(importVaultBackup(file, replacementPhrase), /عبارة المرور/);
  await assert.rejects(importVaultBackup(new File(["نسخة غير قابلة للقراءة"], "failed.ameen"), originalPhrase));
  assert.equal((await listVaultItems(key)).length, 2);
  assert.equal((await loadPersonalRecords(key)).length, 1);
});

test("accepts the previous Ameen backup format and invalidates old session keys after restore", async () => {
  const { key, file } = await demoBackup();
  const version3 = JSON.parse(await file.text());
  version3.version = 3;
  delete version3.manifest;
  assert.equal(await importVaultBackup(new File([JSON.stringify(version3)], "previous.ameen"), originalPhrase), 1);
  await assert.rejects(addNoteToVault("جلسة قديمة", "لا يُحفظ", key), /أعد فتحها/);
  const reopened = await unlockOrCreateVault(originalPhrase);
  assert.equal((await listVaultItems(reopened.key)).length, 1);
});

test("rolls back existing items and metadata if the restore transaction is interrupted", async (context) => {
  const { key, file } = await demoBackup();
  await addNoteToVault("أضيفت بعد التصدير", "تبقى عند فشل الحفظ", key);
  const add = IDBObjectStore.prototype.add;
  const interruption = context.mock.method(IDBObjectStore.prototype, "add", function (this: IDBObjectStore, ...args: Parameters<typeof add>) {
    if (this.name === "encrypted-items") throw new DOMException("Simulated storage failure", "QuotaExceededError");
    return add.apply(this, args);
  });
  await assert.rejects(importVaultBackup(file, originalPhrase), { name: "QuotaExceededError" });
  interruption.mock.restore();
  assert.equal((await listVaultItems(key)).length, 2);
  assert.equal((await loadPersonalRecords(key)).length, 1);
  assert.equal(await importVaultBackup(file, originalPhrase), 1);
});

test("migrates a legacy Haseen vault with a 96-bit IV and fallback KDF", async () => {
  const encoder = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const material = await crypto.subtle.importKey("raw", encoder.encode(originalPhrase), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 310_000 },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt"],
  );
  const encode = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");
  const verifier = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode("HASEEN_VAULT_VERIFIED_V1"));
  const note = "legacy note";
  const noteIv = crypto.getRandomValues(new Uint8Array(12));
  const noteCiphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: noteIv }, key, encoder.encode(note));
  const vault = { salt: encode(salt), verifier: encode(new Uint8Array(verifier)), verifierIv: encode(iv) };
  localStorage.setItem("haseen.vault.salt", vault.salt);
  localStorage.setItem("haseen.vault.verifier", vault.verifier);
  localStorage.setItem("haseen.vault.verifierIv", vault.verifierIv);
  const oldSession = await unlockOrCreateVault(originalPhrase);
  assert.equal(oldSession.created, false);
  assert.equal(oldSession.iterations, 310_000);
  await addNoteToVault("كتابة بعد فتح التخزين القديم", "عينة", oldSession.key);
  assert.equal(localStorage.getItem("haseen.vault.verifier"), null);
  const legacy = {
    schema: "haseen-encrypted-backup", version: 1, vault,
    items: [{
      id: "legacy-note", name: "legacy note", kind: "note", mime: "text/plain", size: note.length,
      createdAt: "2025-01-01T00:00:00.000Z", hash: createHash("sha256").update(note).digest("hex"),
      iv: encode(noteIv), ciphertext: encode(new Uint8Array(noteCiphertext)),
    }],
  };
  assert.equal(await importVaultBackup(new File([JSON.stringify(legacy)], "legacy.haseen"), originalPhrase), 1);
  const reopened = await unlockOrCreateVault(originalPhrase);
  assert.equal(reopened.iterations, 310_000);
  const [stored] = await listVaultItems(reopened.key);
  assert.equal((await decryptVaultItem(stored, reopened.key)).integrity, true);
});

test("passphrase rotation preserves both vault items and personal records", async () => {
  const { key } = await demoBackup();
  const nextKey = await changeVaultPassword(replacementPhrase, key);
  await assert.rejects(unlockOrCreateVault(originalPhrase));
  await assert.rejects(listVaultItems(key), /أعد فتحها/);
  const [item] = await listVaultItems(nextKey);
  assert.equal((await decryptVaultItem(item, nextKey)).integrity, true);
  assert.equal((await loadPersonalRecords(nextKey)).length, 1);
});
