export type VaultItem = {
  id: string;
  name: string;
  kind: "file" | "note";
  mime: string;
  size: number;
  createdAt: string;
  iv: ArrayBuffer;
  ciphertext: ArrayBuffer;
  hash: string;
  cryptoVersion?: 2;
  metaIv?: ArrayBuffer;
  metaCiphertext?: ArrayBuffer;
};

export type PersonalRecord = {
  id: string;
  category: "هوية" | "تواصل" | "مالي" | "صحي" | "استرداد" | "أخرى";
  classification: "شخصي" | "سري" | "شديد السرية";
  label: string;
  value: string;
  createdAt: string;
  updatedAt: string;
};

export type SecurityEvent = {
  id: string;
  action: string;
  detail: string;
  createdAt: string;
};

export type PasswordReport = {
  score: number;
  label: string;
  color: "danger" | "warning" | "good" | "excellent";
  suggestions: string[];
  crackTime: string;
};

export type SensitiveFinding = {
  type: string;
  severity: "مرتفع" | "متوسط" | "منخفض";
  count: number;
  sample: string;
  advice: string;
};

export type ThreatReport = {
  score: number;
  verdict: "آمن غالبًا" | "يحتاج حذرًا" | "خطر مرتفع";
  reasons: { title: string; detail: string; severity: "high" | "medium" | "low" }[];
  links: string[];
};

const DB_NAME = "haseen-vault-v1";
const STORE_NAME = "encrypted-items";
const VAULT_STATE_STORE = "vault-state";
const VAULT_STATE_KEY = "current";
const META_KEYS = {
  salt: "haseen.vault.salt",
  verifier: "haseen.vault.verifier",
  verifierIv: "haseen.vault.verifierIv",
  iterations: "haseen.vault.kdf.iterations",
  personal: "ameen.personal.encrypted",
  personalIv: "ameen.personal.iv",
  audit: "ameen.security.audit",
};
const VERIFIER_TEXT = "HASEEN_VAULT_VERIFIED_V1";
const CURRENT_KDF_ITERATIONS = 600_000;
const LEGACY_KDF_ITERATIONS = 310_000;
const PERSONAL_AAD = "AMEEN_PERSONAL_CONTAINER_V1";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

type VaultState = {
  generation: string;
  revision: number;
  salt: string;
  verifier: string;
  verifierIv: string;
  iterations: number;
  personal: string | null;
  personalIv: string | null;
};

type BackupMetadata = Omit<VaultState, "generation" | "revision">;
const vaultKeyGenerations = new WeakMap<CryptoKey, string>();

function bytesToBase64(value: ArrayBuffer | Uint8Array): string {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  let binary = "";
  const chunkSize = 0x8000;
  for (let index = 0; index < bytes.length; index += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunkSize));
  }
  return btoa(binary);
}

function base64ToBuffer(value: string): ArrayBuffer {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes.buffer;
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(bytes);
  return bytes;
}

function textToBuffer(value: string): ArrayBuffer {
  const bytes = encoder.encode(value);
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

async function deriveKey(password: string, salt: ArrayBuffer, iterations: number): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function encryptBytes(data: ArrayBuffer, key: CryptoKey, additionalData?: ArrayBuffer) {
  // NCS-2:2025 requires a unique GCM nonce/IV of at least 128 bits.
  // decryptBytes intentionally accepts the stored IV length so existing 96-bit
  // Haseen vault items remain readable after the product rename/migration.
  const iv = randomBytes(16);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128, ...(additionalData ? { additionalData } : {}) }, key, data);
  return { iv: iv.buffer, ciphertext };
}

async function decryptBytes(ciphertext: ArrayBuffer, iv: ArrayBuffer, key: CryptoKey, additionalData?: ArrayBuffer) {
  return crypto.subtle.decrypt({ name: "AES-GCM", iv, tagLength: 128, ...(additionalData ? { additionalData } : {}) }, key, ciphertext);
}

async function sha256(data: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function itemAad(id: string, purpose: "data" | "meta") {
  return textToBuffer(`AMEEN_ITEM_V2:${purpose}:${id}`);
}

function validKdfIterations(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= LEGACY_KDF_ITERATIONS && value <= 2_000_000;
}

export function getVaultSecurityInfo(iterations = CURRENT_KDF_ITERATIONS) {
  return {
    iterations,
    targetIterations: CURRENT_KDF_ITERATIONS,
    algorithm: "AES-GCM 256",
    ivBits: 128,
    metadataEncryption: 2,
  };
}

export function logSecurityEvent(action: string, detail: string) {
  if (typeof window === "undefined") return;
  try {
    const current = getSecurityEvents();
    const event: SecurityEvent = { id: crypto.randomUUID(), action, detail, createdAt: new Date().toISOString() };
    localStorage.setItem(META_KEYS.audit, JSON.stringify([event, ...current].slice(0, 40)));
  } catch {
    // A local audit-log failure cannot undo a committed vault transaction.
  }
}

export function getSecurityEvents(): SecurityEvent[] {
  if (typeof window === "undefined") return [];
  try {
    const parsed = JSON.parse(localStorage.getItem(META_KEYS.audit) || "[]");
    return Array.isArray(parsed) ? parsed.filter((item) => item?.id && item?.action && item?.createdAt).slice(0, 40) : [];
  } catch {
    return [];
  }
}

export function clearSecurityEvents() {
  if (typeof window !== "undefined") localStorage.removeItem(META_KEYS.audit);
}

function openVaultDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 2);
    let blocked = false;
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) db.createObjectStore(STORE_NAME, { keyPath: "id" });
      if (!db.objectStoreNames.contains(VAULT_STATE_STORE)) db.createObjectStore(VAULT_STATE_STORE);
    };
    request.onsuccess = () => {
      const db = request.result;
      if (blocked) { db.close(); return; }
      db.onversionchange = () => db.close();
      resolve(db);
    };
    request.onblocked = () => {
      blocked = true;
      reject(new Error("أغلق علامات تبويب أمين القديمة ثم أعد المحاولة لتحديث الخزنة"));
    };
    request.onerror = () => reject(request.error || new Error("تعذر فتح التخزين المحلي"));
  });
}

function readLegacyVaultState(): VaultState | null {
  const salt = localStorage.getItem(META_KEYS.salt);
  const verifier = localStorage.getItem(META_KEYS.verifier);
  const verifierIv = localStorage.getItem(META_KEYS.verifierIv);
  if (!salt || !verifier || !verifierIv) return null;
  const savedIterations = Number(localStorage.getItem(META_KEYS.iterations));
  return {
    generation: verifier, revision: 0, salt, verifier, verifierIv,
    iterations: validKdfIterations(savedIterations) ? savedIterations : LEGACY_KDF_ITERATIONS,
    personal: localStorage.getItem(META_KEYS.personal),
    personalIv: localStorage.getItem(META_KEYS.personalIv),
  };
}

async function vaultTransaction<T>(
  mode: IDBTransactionMode,
  action: (state: VaultState | null, items: IDBObjectStore, metadata: IDBObjectStore, complete: (value: T) => void) => void,
): Promise<T> {
  const db = await openVaultDb();
  return new Promise<T>((resolve, reject) => {
    const transaction = db.transaction([STORE_NAME, VAULT_STATE_STORE], mode);
    const items = transaction.objectStore(STORE_NAME);
    const metadata = transaction.objectStore(VAULT_STATE_STORE);
    const current = metadata.get(VAULT_STATE_KEY);
    let result: T;
    let failure: unknown;
    transaction.oncomplete = () => { db.close(); resolve(result); };
    transaction.onabort = () => { db.close(); reject(failure ?? transaction.error ?? new Error("أُلغيت عملية الخزنة")); };
    current.onsuccess = () => {
      try {
        const state = (current.result as VaultState | undefined) ?? readLegacyVaultState();
        action(state, items, metadata, (value) => { result = value; });
      } catch (error) {
        failure = error;
        transaction.abort();
      }
    };
  });
}

function readVaultState(): Promise<VaultState | null> {
  return vaultTransaction<VaultState | null>("readonly", (state, _items, _metadata, complete) => complete(state));
}

function readVaultSnapshot(key?: CryptoKey): Promise<{ state: VaultState | null; items: VaultItem[] }> {
  return vaultTransaction("readonly", (state, items, _metadata, complete) => {
    if (key) requireVaultKey(state, key);
    const request = items.getAll();
    request.onsuccess = () => complete({ state, items: request.result as VaultItem[] });
  });
}

function requireVaultKey(state: VaultState | null, key: CryptoKey): asserts state is VaultState {
  if (!state || vaultKeyGenerations.get(key) !== state.generation) {
    throw new Error("تغيّرت الخزنة. أعد فتحها قبل متابعة العمل");
  }
}

function requireSameRevision(current: VaultState | null, expected: VaultState | null) {
  if (current?.generation !== expected?.generation || current?.revision !== expected?.revision) {
    throw new Error("تغيّرت الخزنة أثناء العملية. راجع محتواها ثم أعد المحاولة");
  }
}

function clearLegacyVaultState() {
  try {
    const { salt, verifier, verifierIv, iterations, personal, personalIv } = META_KEYS;
    for (const key of [salt, verifier, verifierIv, iterations, personal, personalIv]) localStorage.removeItem(key);
  } catch {
    // IndexedDB remains authoritative if legacy storage is unavailable.
  }
}

async function writeVault(
  update: (current: VaultState | null, items: IDBObjectStore) => VaultState,
): Promise<void> {
  await vaultTransaction<void>("readwrite", (state, items, metadata, complete) => {
    metadata.put(update(state, items), VAULT_STATE_KEY);
    complete();
  });
  clearLegacyVaultState();
}

export async function vaultExists() {
  return typeof window !== "undefined" && Boolean(await readVaultState());
}

async function verifyVaultPassword(password: string, metadata: BackupMetadata) {
  const key = await deriveKey(password, base64ToBuffer(metadata.salt), metadata.iterations);
  try {
    const clear = await decryptBytes(base64ToBuffer(metadata.verifier), base64ToBuffer(metadata.verifierIv), key);
    if (decoder.decode(clear) === VERIFIER_TEXT) return key;
  } catch {
    // The verifier can fail with an incorrect phrase or damaged encrypted data.
  }
  throw new Error("عبارة المرور غير صحيحة أو بيانات التحقق تالفة");
}

async function createVaultState(password: string, personal: PersonalRecord[] = []) {
  const salt = randomBytes(16);
  const key = await deriveKey(password, salt.buffer, CURRENT_KDF_ITERATIONS);
  const verifier = await encryptBytes(textToBuffer(VERIFIER_TEXT), key);
  const encryptedRecords = personal.length ? await encryptPersonalContainer(personal, key) : null;
  const state: VaultState = {
    generation: crypto.randomUUID(), revision: 0,
    salt: bytesToBase64(salt), verifier: bytesToBase64(verifier.ciphertext), verifierIv: bytesToBase64(verifier.iv),
    iterations: CURRENT_KDF_ITERATIONS,
    personal: encryptedRecords ? bytesToBase64(encryptedRecords.ciphertext) : null,
    personalIv: encryptedRecords ? bytesToBase64(encryptedRecords.iv) : null,
  };
  return { state, key };
}

export async function unlockOrCreateVault(password: string): Promise<{ key: CryptoKey; created: boolean; iterations: number }> {
  if (password.length < 10) throw new Error("عبارة المرور الحالية يجب أن تكون من 10 أحرف على الأقل");
  if (!crypto.subtle) throw new Error("تشفير الخزنة متاح عند فتح أمين عبر رابط آمن");
  const current = await readVaultState();
  if (current) {
    const key = await verifyVaultPassword(password, current);
    vaultKeyGenerations.set(key, current.generation);
    logSecurityEvent("فتح الخزنة", "تم تحقق عبارة المرور محليًا");
    return { key, created: false, iterations: current.iterations };
  }

  if (password.length < 14) throw new Error("استخدم عبارة مرور جديدة من 14 حرفًا على الأقل");
  const { state, key } = await createVaultState(password);
  const created = await vaultTransaction<boolean>("readwrite", (existing, items, metadata, complete) => {
    requireSameRevision(existing, null);
    const count = items.count();
    count.onsuccess = () => {
      if (count.result > 0) { complete(false); return; }
      metadata.put(state, VAULT_STATE_KEY);
      complete(true);
    };
  });
  if (!created) throw new Error("بيانات الخزنة موجودة وبيانات فتحها مفقودة. استعد نسخة احتياطية سليمة");
  vaultKeyGenerations.set(key, state.generation);
  logSecurityEvent("إنشاء الخزنة", "أُنشئت خزنة جديدة بإعدادات التشفير الحالية");
  return { key, created: true, iterations: state.iterations };
}

async function hydrateVaultItem(item: VaultItem, key: CryptoKey) {
  if (item.cryptoVersion !== 2) return item;
  if (!item.metaIv || !item.metaCiphertext) throw new Error("البيانات الوصفية للعنصر ناقصة");
  const clear = await decryptBytes(item.metaCiphertext, item.metaIv, key, itemAad(item.id, "meta"));
  const metadata = JSON.parse(decoder.decode(clear)) as Pick<VaultItem, "name" | "kind" | "mime" | "size" | "createdAt" | "hash">;
  return { ...item, ...metadata };
}

export async function listVaultItems(key?: CryptoKey): Promise<VaultItem[]> {
  const { items } = await readVaultSnapshot(key);
  const hydrated = key ? await Promise.all(items.map((item) => hydrateVaultItem(item, key))) : items;
  return hydrated.sort((a, b) => (b.createdAt || b.id).localeCompare(a.createdAt || a.id));
}

async function saveVaultItem(item: VaultItem, key: CryptoKey): Promise<VaultItem> {
  await writeVault((state, items) => {
    requireVaultKey(state, key);
    items.put(item);
    return { ...state, revision: state.revision + 1 };
  });
  return hydrateVaultItem(item, key);
}

async function encryptVaultItem(metadata: Pick<VaultItem, "id" | "name" | "kind" | "mime" | "size" | "createdAt" | "hash">, clear: ArrayBuffer, key: CryptoKey): Promise<VaultItem> {
  const encrypted = await encryptBytes(clear, key, itemAad(metadata.id, "data"));
  const encryptedMeta = await encryptBytes(textToBuffer(JSON.stringify({
    name: metadata.name,
    kind: metadata.kind,
    mime: metadata.mime,
    size: metadata.size,
    createdAt: metadata.createdAt,
    hash: metadata.hash,
  })), key, itemAad(metadata.id, "meta"));
  return {
    id: metadata.id,
    name: "عنصر مشفر",
    kind: "file",
    mime: "application/octet-stream",
    size: 0,
    createdAt: "",
    iv: encrypted.iv,
    ciphertext: encrypted.ciphertext,
    hash: "",
    cryptoVersion: 2,
    metaIv: encryptedMeta.iv,
    metaCiphertext: encryptedMeta.ciphertext,
  };
}

export async function addFileToVault(file: File, key: CryptoKey): Promise<VaultItem> {
  const clear = await file.arrayBuffer();
  const metadata = {
    id: crypto.randomUUID(),
    name: file.name,
    kind: "file" as const,
    mime: file.type || "application/octet-stream",
    size: file.size,
    createdAt: new Date().toISOString(),
    hash: await sha256(clear),
  };
  const item = await saveVaultItem(await encryptVaultItem(metadata, clear, key), key);
  logSecurityEvent("إضافة ملف", "شُفّر محتوى الملف وبياناته الوصفية محليًا");
  return item;
}

export async function addNoteToVault(title: string, content: string, key: CryptoKey): Promise<VaultItem> {
  const clear = textToBuffer(content);
  const metadata = {
    id: crypto.randomUUID(),
    name: title.trim() || "ملاحظة آمنة",
    kind: "note" as const,
    mime: "text/plain;charset=utf-8",
    size: clear.byteLength,
    createdAt: new Date().toISOString(),
    hash: await sha256(clear),
  };
  const item = await saveVaultItem(await encryptVaultItem(metadata, clear, key), key);
  logSecurityEvent("إضافة ملاحظة", "شُفرت الملاحظة وبياناتها الوصفية محليًا");
  return item;
}

export async function decryptVaultItem(item: VaultItem, key: CryptoKey): Promise<{ data: ArrayBuffer; integrity: boolean }> {
  const data = await decryptBytes(item.ciphertext, item.iv, key, item.cryptoVersion === 2 ? itemAad(item.id, "data") : undefined);
  return { data, integrity: (await sha256(data)) === item.hash };
}

export async function removeVaultItem(id: string, key: CryptoKey): Promise<void> {
  await writeVault((state, items) => {
    requireVaultKey(state, key);
    items.delete(id);
    return { ...state, revision: state.revision + 1 };
  });
  logSecurityEvent("حذف عنصر", "أزيل عنصر مشفر من التخزين المحلي");
}

async function encryptPersonalContainer(records: PersonalRecord[], key: CryptoKey) {
  return encryptBytes(textToBuffer(JSON.stringify(records)), key, textToBuffer(PERSONAL_AAD));
}

async function decryptPersonalRecords(metadata: BackupMetadata, key: CryptoKey): Promise<PersonalRecord[]> {
  if (!metadata.personal && !metadata.personalIv) return [];
  if (!metadata.personal || !metadata.personalIv) throw new Error("بيانات محفظة البيانات الشخصية ناقصة");
  try {
    const clear = await decryptBytes(base64ToBuffer(metadata.personal), base64ToBuffer(metadata.personalIv), key, textToBuffer(PERSONAL_AAD));
    const parsed = JSON.parse(decoder.decode(clear));
    if (!Array.isArray(parsed) || parsed.some((record) => !record?.id || !record?.label || typeof record.value !== "string")) {
      throw new Error("بيانات المحفظة غير صالحة");
    }
    return parsed;
  } catch {
    throw new Error("تعذر فك تشفير محفظة البيانات الشخصية");
  }
}

export async function loadPersonalRecords(key: CryptoKey): Promise<PersonalRecord[]> {
  const state = await readVaultState();
  requireVaultKey(state, key);
  return decryptPersonalRecords(state, key);
}

async function persistPersonalRecords(records: PersonalRecord[], key: CryptoKey, expected: VaultState) {
  const encrypted = await encryptPersonalContainer(records, key);
  await writeVault((state) => {
    requireVaultKey(state, key);
    requireSameRevision(state, expected);
    return { ...state, revision: state.revision + 1, personal: bytesToBase64(encrypted.ciphertext), personalIv: bytesToBase64(encrypted.iv) };
  });
}

export async function savePersonalRecord(record: Omit<PersonalRecord, "id" | "createdAt" | "updatedAt"> & { id?: string }, key: CryptoKey): Promise<PersonalRecord[]> {
  if (!record.label.trim() || !record.value.trim()) throw new Error("أدخل اسم المعلومة وقيمتها");
  const state = await readVaultState();
  requireVaultKey(state, key);
  const current = await decryptPersonalRecords(state, key);
  const now = new Date().toISOString();
  const existing = record.id ? current.find((item) => item.id === record.id) : undefined;
  const nextRecord: PersonalRecord = {
    id: existing?.id || crypto.randomUUID(),
    category: record.category,
    classification: record.classification,
    label: record.label.trim(),
    value: record.value.trim(),
    createdAt: existing?.createdAt || now,
    updatedAt: now,
  };
  const next = [nextRecord, ...current.filter((item) => item.id !== nextRecord.id)];
  await persistPersonalRecords(next, key, state);
  logSecurityEvent(existing ? "تحديث بيانات شخصية" : "إضافة بيانات شخصية", "حُفظ السجل داخل حاوية مشفرة دون تسجيل محتواه");
  return next;
}

export async function removePersonalRecord(id: string, key: CryptoKey): Promise<PersonalRecord[]> {
  const state = await readVaultState();
  requireVaultKey(state, key);
  const current = await decryptPersonalRecords(state, key);
  const next = current.filter((record) => record.id !== id);
  await persistPersonalRecords(next, key, state);
  logSecurityEvent("حذف بيانات شخصية", "أزيل سجل من الحاوية المشفرة");
  return next;
}

async function replaceVault(expected: VaultState | null, next: VaultState, items: VaultItem[]) {
  await writeVault((current, store) => {
    requireSameRevision(current, expected);
    store.clear();
    for (const item of items) store.add(item);
    return next;
  });
}

export async function changeVaultPassword(newPassword: string, oldKey: CryptoKey): Promise<CryptoKey> {
  if (newPassword.length < 14) throw new Error("استخدم عبارة مرور جديدة من 14 حرفًا على الأقل");
  const { state: previous, items } = await readVaultSnapshot(oldKey);
  requireVaultKey(previous, oldKey);
  const personal = await decryptPersonalRecords(previous, oldKey);
  const { state, key } = await createVaultState(newPassword, personal);
  const reencryptedItems = [];
  for (const stored of items) {
    const item = await hydrateVaultItem(stored, oldKey);
    const decrypted = await decryptVaultItem(item, oldKey);
    if (!decrypted.integrity) throw new Error("فشل تحقق سلامة أحد العناصر؛ أوقف تغيير العبارة وأنشئ نسخة احتياطية");
    reencryptedItems.push(await encryptVaultItem(item, decrypted.data, key));
  }
  await replaceVault(previous, state, reencryptedItems);
  vaultKeyGenerations.set(key, state.generation);
  logSecurityEvent("تغيير عبارة المرور", "أعيد تشفير جميع العناصر والبيانات الوصفية بإعدادات الحماية الحالية");
  return key;
}

const BACKUP_AAD = "AMEEN_BACKUP_MANIFEST_V4";

async function backupDigest(vault: unknown, items: unknown[]) {
  return sha256(textToBuffer(JSON.stringify({ vault, items })));
}

export async function exportVaultBackup(key: CryptoKey): Promise<Blob> {
  const { state, items } = await readVaultSnapshot(key);
  requireVaultKey(state, key);
  const vault: BackupMetadata = {
    salt: state.salt, verifier: state.verifier, verifierIv: state.verifierIv, iterations: state.iterations,
    personal: state.personal, personalIv: state.personalIv,
  };
  const encodedItems = items.map((item) => ({
    ...item,
    iv: bytesToBase64(item.iv),
    ciphertext: bytesToBase64(item.ciphertext),
    ...(item.metaIv ? { metaIv: bytesToBase64(item.metaIv) } : {}),
    ...(item.metaCiphertext ? { metaCiphertext: bytesToBase64(item.metaCiphertext) } : {}),
  }));
  const manifest = await encryptBytes(textToBuffer(await backupDigest(vault, encodedItems)), key, textToBuffer(BACKUP_AAD));
  const backup = {
    schema: "ameen-encrypted-backup",
    version: 4,
    exportedAt: new Date().toISOString(),
    vault,
    items: encodedItems,
    manifest: { iv: bytesToBase64(manifest.iv), ciphertext: bytesToBase64(manifest.ciphertext) },
  };
  logSecurityEvent("نسخة احتياطية", "أُنشئت حزمة مشفرة تشمل الخزنة ومحفظة البيانات الشخصية");
  return new Blob([JSON.stringify(backup)], { type: "application/vnd.ameen.backup+json" });
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readBackupBuffer(value: unknown, kind: "iv" | "salt" | "ciphertext") {
  if (typeof value !== "string" || !value) throw new Error("بيانات النسخة المشفرة ناقصة");
  const buffer = base64ToBuffer(value);
  const length = buffer.byteLength;
  if (kind === "iv" ? length !== 12 && length !== 16 : length < 16) {
    throw new Error("حقول التشفير في النسخة غير صالحة");
  }
  return buffer;
}

function readBackupMetadata(raw: unknown): BackupMetadata {
  if (!isObject(raw) || typeof raw.salt !== "string" || typeof raw.verifier !== "string" || typeof raw.verifierIv !== "string") {
    throw new Error("بيانات الاستعادة ناقصة");
  }
  const { salt, verifier, verifierIv, personal, personalIv } = raw;
  const iterations = raw.iterations ?? LEGACY_KDF_ITERATIONS;
  if (!validKdfIterations(iterations)) throw new Error("إعدادات اشتقاق المفتاح في النسخة غير صالحة");
  readBackupBuffer(salt, "salt");
  readBackupBuffer(verifier, "ciphertext");
  readBackupBuffer(verifierIv, "iv");
  if (personal != null || personalIv != null) {
    if (typeof personal !== "string" || typeof personalIv !== "string") throw new Error("بيانات المحفظة في النسخة ناقصة");
    readBackupBuffer(personal, "ciphertext");
    readBackupBuffer(personalIv, "iv");
  }
  return { salt, verifier, verifierIv, iterations, personal: typeof personal === "string" ? personal : null, personalIv: typeof personalIv === "string" ? personalIv : null };
}

function readBackupItem(raw: unknown): VaultItem {
  if (!isObject(raw) || typeof raw.id !== "string" || !raw.id || typeof raw.name !== "string" ||
    (raw.kind !== "file" && raw.kind !== "note") || typeof raw.mime !== "string" || typeof raw.createdAt !== "string" ||
    typeof raw.hash !== "string" || typeof raw.size !== "number" || !Number.isSafeInteger(raw.size) || raw.size < 0 ||
    (raw.cryptoVersion !== undefined && raw.cryptoVersion !== 2)) {
    throw new Error("سجل غير صالح في النسخة الاحتياطية");
  }
  const { id, name, kind, mime, size, createdAt, hash } = raw;
  const item: VaultItem = { id, name, kind, mime, size, createdAt, hash, iv: readBackupBuffer(raw.iv, "iv"), ciphertext: readBackupBuffer(raw.ciphertext, "ciphertext") };
  if (raw.cryptoVersion !== 2) return item;
  return { ...item, cryptoVersion: 2, metaIv: readBackupBuffer(raw.metaIv, "iv"), metaCiphertext: readBackupBuffer(raw.metaCiphertext, "ciphertext") };
}

export async function importVaultBackup(file: File, password: string): Promise<number> {
  const previous = await readVaultState();
  let parsed: unknown;
  try {
    parsed = JSON.parse(await file.text());
  } catch {
    throw new Error("ملف النسخة الاحتياطية غير صالح");
  }
  if (!isObject(parsed) || !Array.isArray(parsed.items) ||
    !((parsed.schema === "ameen-encrypted-backup" && typeof parsed.version === "number" && [2, 3, 4].includes(parsed.version)) ||
      (parsed.schema === "haseen-encrypted-backup" && parsed.version === 1))) {
    throw new Error("ملف النسخة الاحتياطية غير صالح");
  }
  const vault = readBackupMetadata(parsed.vault);
  const key = await verifyVaultPassword(password, vault);
  const items: VaultItem[] = [];
  const ids = new Set<string>();
  try {
    if (parsed.version === 4) {
      if (!isObject(parsed.manifest)) throw new Error("بيانات التحقق من الحزمة ناقصة");
      const manifest = await decryptBytes(
        readBackupBuffer(parsed.manifest.ciphertext, "ciphertext"),
        readBackupBuffer(parsed.manifest.iv, "iv"),
        key,
        textToBuffer(BACKUP_AAD),
      );
      if (decoder.decode(manifest) !== await backupDigest(parsed.vault, parsed.items)) throw new Error("محتوى الحزمة غير مطابق");
    }
    await decryptPersonalRecords(vault, key);
    for (const raw of parsed.items) {
      const stored = readBackupItem(raw);
      if (ids.has(stored.id)) throw new Error("معرّف مكرر في النسخة");
      const item = await hydrateVaultItem(stored, key);
      const { data, integrity } = await decryptVaultItem(item, key);
      if (!integrity || data.byteLength !== item.size || typeof item.name !== "string" ||
        (item.kind !== "file" && item.kind !== "note") || typeof item.mime !== "string" || typeof item.createdAt !== "string") {
        throw new Error("أحد عناصر النسخة غير صالح");
      }
      ids.add(stored.id);
      items.push(stored);
    }
  } catch {
    throw new Error("تعذر التحقق من سلامة النسخة الاحتياطية. جرّب نسخة أخرى");
  }
  await replaceVault(previous, { ...vault, generation: crypto.randomUUID(), revision: 0 }, items);
  logSecurityEvent("استعادة نسخة", "استُعيدت حزمة الخزنة المشفرة محليًا");
  return items.length;
}

const commonPasswords = new Set([
  "123456", "12345678", "123456789", "password", "qwerty", "admin", "iloveyou", "000000", "111111", "letmein", "welcome", "abc123",
]);

export function analyzePassword(password: string): PasswordReport {
  if (!password) return { score: 0, label: "أدخل كلمة مرور", color: "danger", suggestions: ["لن تُحفظ كلمة المرور أو تُرسل كاملة"], crackTime: "—" };
  let score = Math.min(42, password.length * 3);
  const classes = [/[a-z]/.test(password), /[A-Z]/.test(password), /\d/.test(password), /[^A-Za-z0-9]/.test(password)].filter(Boolean).length;
  score += classes * 11;
  if (password.length >= 14) score += 10;
  if (password.length >= 18) score += 8;
  if (/(.)\1{2,}/.test(password)) score -= 18;
  if (/1234|abcd|qwerty|asdf|9876/i.test(password)) score -= 22;
  if (commonPasswords.has(password.toLowerCase())) score = 3;
  score = Math.max(0, Math.min(100, score));

  const suggestions: string[] = [];
  if (password.length < 14) suggestions.push("استخدم 14 حرفًا أو أكثر");
  if (classes < 3) suggestions.push("امزج الحروف والأرقام والرموز");
  if (/1234|abcd|qwerty|asdf|9876/i.test(password)) suggestions.push("تجنب التسلسلات المتوقعة");
  if (suggestions.length === 0) suggestions.push("تركيبة قوية؛ اجعلها فريدة لهذا الحساب");

  const pool = (/[a-z]/.test(password) ? 26 : 0) + (/[A-Z]/.test(password) ? 26 : 0) + (/\d/.test(password) ? 10 : 0) + (/[^A-Za-z0-9]/.test(password) ? 32 : 0);
  const guesses = Math.pow(Math.max(pool, 1), Math.min(password.length, 24));
  const seconds = guesses / 10_000_000_000;
  let crackTime = "أقل من ثانية";
  if (seconds > 60) crackTime = `${Math.floor(seconds / 60).toLocaleString("ar-SA")} دقيقة`;
  if (seconds > 3600) crackTime = `${Math.floor(seconds / 3600).toLocaleString("ar-SA")} ساعة`;
  if (seconds > 31_536_000) crackTime = `${Math.floor(seconds / 31_536_000).toLocaleString("ar-SA")} سنة`;
  if (seconds > 31_536_000_000_000) crackTime = "آلاف القرون";

  if (score < 35) return { score, label: "ضعيفة", color: "danger", suggestions, crackTime };
  if (score < 65) return { score, label: "متوسطة", color: "warning", suggestions, crackTime };
  if (score < 85) return { score, label: "قوية", color: "good", suggestions, crackTime };
  return { score, label: "ممتازة", color: "excellent", suggestions, crackTime };
}

export async function checkPwnedPassword(password: string): Promise<number> {
  if (!crypto.subtle) throw new Error("الفحص الخارجي متاح عبر رابط HTTPS الآمن");
  const digest = await crypto.subtle.digest("SHA-1", encoder.encode(password));
  const hash = Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { "Add-Padding": "true" } });
  if (!response.ok) throw new Error("تعذر الاتصال بقاعدة بيانات كلمات المرور المسرّبة");
  const match = (await response.text()).split("\n").find((line) => line.split(":")[0]?.trim() === suffix);
  return match ? Number(match.split(":")[1]?.trim() || 0) : 0;
}

function mask(value: string) {
  if (value.length <= 6) return `${value.slice(0, 1)}•••`;
  return `${value.slice(0, 3)}••••${value.slice(-2)}`;
}

function luhn(value: string) {
  const digits = value.replace(/\D/g, "");
  let sum = 0;
  let alternate = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index]);
    if (alternate) { digit *= 2; if (digit > 9) digit -= 9; }
    sum += digit;
    alternate = !alternate;
  }
  return digits.length >= 13 && sum % 10 === 0;
}

export function scanSensitiveText(text: string): { score: number; findings: SensitiveFinding[] } {
  const findings: SensitiveFinding[] = [];
  const add = (type: string, matches: string[], severity: SensitiveFinding["severity"], advice: string) => {
    if (matches.length) findings.push({ type, count: matches.length, severity, sample: mask(matches[0]), advice });
  };
  const emails = text.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi) || [];
  const phones = text.match(/(?:\+?966|0)?5\d{8}\b/g) || [];
  const ibans = text.match(/\bSA\d{22}\b/gi) || [];
  const ids = text.match(/\b[12]\d{9}\b/g) || [];
  const cards = (text.match(/\b(?:\d[ -]?){13,19}\b/g) || []).filter(luhn);
  const otp = /(?:رمز|تحقق|تأكيد|otp|code)[^\d]{0,12}(\d{4,6})/gi;
  const codes = Array.from(text.matchAll(otp)).map((entry) => entry[1]);
  const credentials = text.match(/(?:كلمة المرور|password|passcode)\s*[:=]\s*\S+/gi) || [];

  add("كلمة مرور مكتوبة", credentials, "مرتفع", "احذف بيانات الدخول ولا ترسلها في الرسائل أو المستندات.");
  add("رقم بطاقة دفع", cards, "مرتفع", "أخفِ الرقم واستخدم قناة دفع موثوقة.");
  add("رقم آيبان سعودي", ibans, "مرتفع", "شارك الآيبان فقط مع الجهة المقصودة وبعد التحقق منها.");
  add("رمز تحقق لمرة واحدة", codes, "مرتفع", "رمز التحقق سري ولا تطلبه الجهات الموثوقة عبر الرسائل.");
  add("رقم هوية محتمل", ids, "متوسط", "تأكد من ضرورة مشاركة الهوية وغطِّ الأرقام غير المطلوبة.");
  add("رقم جوال", phones, "متوسط", "راجع الجمهور المقصود قبل مشاركة رقمك.");
  add("بريد إلكتروني", emails, "منخفض", "تجنب نشر البريد علنًا إن لم يكن مخصصًا للتواصل العام.");

  const weights = { مرتفع: 25, متوسط: 15, منخفض: 7 } as const;
  const score = Math.min(100, findings.reduce((total, item) => total + weights[item.severity] + Math.min(item.count - 1, 3) * 3, 0));
  return { score, findings };
}

export function analyzeThreat(input: string): ThreatReport {
  const reasons: ThreatReport["reasons"] = [];
  const links = input.match(/https?:\/\/[^\s<>"]+|www\.[^\s<>"]+/gi) || [];
  const add = (title: string, detail: string, severity: "high" | "medium" | "low") => {
    if (!reasons.some((reason) => reason.title === title)) reasons.push({ title, detail, severity });
  };

  if (/(عاجل|فوراً|فورا|حالاً|خلال 24|urgent|immediately|last chance)/i.test(input)) add("استعجال غير مبرر", "الرسالة تضغط عليك لاتخاذ قرار سريع قبل التحقق.", "medium");
  if (/(رمز التحقق|otp|كلمة المرور|password|بيانات الدخول|رقم البطاقة)/i.test(input)) add("طلب معلومات سرية", "الرسالة تشير إلى بيانات لا ينبغي مشاركتها مع أي شخص.", "high");
  if (/(ربحت|جائزة|هدية|مكافأة|تحويل مالي|استرداد|prize|winner|reward)/i.test(input)) add("إغراء مالي أو جائزة", "العروض المفاجئة من أكثر أساليب التصيد شيوعًا.", "medium");
  if (/(إيقاف حساب|تعليق حساب|حظر حساب|مخالفة|غرامة|account suspended|verify account)/i.test(input)) add("تهديد بعاقبة", "التهديد بإيقاف الحساب يُستخدم لدفع الضحية إلى رابط مزيف.", "high");

  for (const raw of links) {
    try {
      const normalized = raw.startsWith("www.") ? `https://${raw}` : raw;
      const url = new URL(normalized);
      const host = url.hostname.toLowerCase();
      if (url.protocol === "http:") add("اتصال غير مشفر", "الرابط يستخدم HTTP ولا يحمي البيانات أثناء النقل.", "high");
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) add("رابط بعنوان رقمي", "استخدام عنوان IP بدل اسم نطاق واضح مؤشر يحتاج تحققًا.", "high");
      if (host.includes("xn--")) add("نطاق بحروف مشفّرة", "قد يكون النطاق يحاكي اسمًا معروفًا بأحرف متشابهة.", "high");
      if (raw.includes("@")) add("إخفاء وجهة الرابط", "وجود @ قد يجعل الوجهة الحقيقية مختلفة عما يبدو.", "high");
      if (["bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy"].includes(host)) add("رابط مختصر", "الرابط يخفي الوجهة النهائية؛ افتحه فقط بعد التحقق.", "medium");
      if (/(login|verify|secure|update|wallet|gift|prize|bonus)/i.test(`${host}${url.pathname}`)) add("عبارات تصيد في الرابط", "عنوان الرابط يستخدم كلمات شائعة في صفحات تسجيل الدخول المزيفة.", "medium");
      if (host.split(".").length > 4) add("نطاق فرعي طويل", "كثرة الأجزاء قد تُستخدم لإخفاء اسم النطاق الحقيقي.", "medium");
      if (raw.length > 130) add("رابط طويل ومعقد", "طول الرابط يخفي تفاصيل الوجهة ويصعّب مراجعتها.", "low");
    } catch {
      add("صيغة رابط غير سليمة", "تعذر فهم بنية الرابط؛ لا تفتحه قبل التأكد من المصدر.", "medium");
    }
  }

  if (!links.length && /www\.|\.com|\.net|\.sa/i.test(input)) add("عنوان غير مكتمل", "يبدو أن الرسالة تحتوي عنوانًا غير واضح أو غير قابل للتحقق.", "low");
  const weights = { high: 28, medium: 16, low: 8 } as const;
  const score = Math.min(100, reasons.reduce((total, reason) => total + weights[reason.severity], 0));
  const verdict = score >= 58 ? "خطر مرتفع" : score >= 25 ? "يحتاج حذرًا" : "آمن غالبًا";
  return { score, verdict, reasons, links };
}
