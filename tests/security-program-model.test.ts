import assert from "node:assert/strict";
import test from "node:test";

import {
  ENTERPRISE_DOMAINS,
  createDefaultSecurityProgram,
  enterpriseMaturity,
  normalizeSecurityProgramData,
  removeSecurityProgram,
  saveSecurityProgram,
  unlockOrCreateSecurityProgram,
} from "../app/security-program.ts";

class MemoryStorage {
  private values = new Map<string, string>();

  getItem(key: string) { return this.values.get(key) ?? null; }
  setItem(key: string, value: string) { this.values.set(key, value); }
  removeItem(key: string) { this.values.delete(key); }
  clear() { this.values.clear(); }
}

const storage = new MemoryStorage();
Object.defineProperty(globalThis, "localStorage", { value: storage, configurable: true });

test("creates the complete enterprise capability model", () => {
  const program = createDefaultSecurityProgram();
  assert.equal(ENTERPRISE_DOMAINS.length, 5);
  assert.equal(program.advancedCapabilities.length, 15);
  assert.equal(new Set(program.advancedCapabilities.map((capability) => capability.id)).size, 15);
  assert.equal(enterpriseMaturity(program), 0);
  assert.equal(program.advancedCapabilities.filter((capability) => capability.requiresExternalPlatform).length, 12);
});

test("migrates a v5 program without losing existing records", () => {
  const current = createDefaultSecurityProgram();
  current.controls[0] = { ...current.controls[0], status: "implemented", evidence: "دليل سابق" };
  current.risks.push({ id: "risk-old", asset: "نظام قديم", threat: "اختبار ترحيل", likelihood: 2, impact: 4, mitigation: "معالجة", owner: "الفريق", status: "treating" });
  const legacy = { ...current, advancedCapabilities: undefined };
  const migrated = normalizeSecurityProgramData(legacy);
  assert.equal(migrated.controls[0].evidence, "دليل سابق");
  assert.equal(migrated.risks[0].id, "risk-old");
  assert.equal(migrated.advancedCapabilities.length, 15);
});

test("encrypts advanced evidence and reopens it only with the original passphrase", async () => {
  storage.clear();
  const passphrase = "Ameen enterprise passphrase 2026!";
  const created = await unlockOrCreateSecurityProgram(passphrase);
  const initialEnvelope = storage.getItem("ameen.security-program.encrypted.v1");
  assert.ok(initialEnvelope);
  assert.match(initialEnvelope, /"algorithm":"AES-GCM-256"/);
  assert.match(initialEnvelope, /"iterations":600000/);

  const secretEvidence = "ZTNA-PILOT-PRIVATE-EVIDENCE";
  const updated = {
    ...created.data,
    advancedCapabilities: created.data.advancedCapabilities.map((capability, index) => index === 0 ? { ...capability, status: "integrating" as const, owner: "فريق الهوية", evidence: secretEvidence } : capability),
  };
  await saveSecurityProgram(created.key, updated);
  const encryptedEnvelope = storage.getItem("ameen.security-program.encrypted.v1");
  assert.ok(encryptedEnvelope);
  assert.notEqual(encryptedEnvelope, initialEnvelope);
  assert.equal(encryptedEnvelope.includes(secretEvidence), false);
  assert.equal(encryptedEnvelope.includes("فريق الهوية"), false);

  const reopened = await unlockOrCreateSecurityProgram(passphrase);
  assert.equal(reopened.created, false);
  assert.equal(reopened.data.advancedCapabilities[0].evidence, secretEvidence);
  await assert.rejects(() => unlockOrCreateSecurityProgram("This is definitely the wrong passphrase!"), /غير صحيحة|تالف/);
  removeSecurityProgram();
});
