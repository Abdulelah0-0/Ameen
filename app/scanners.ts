import { analyzeThreat, type ThreatReport } from "./security";

export type ScanSeverity = "high" | "medium" | "low";

export type ScanFinding = {
  title: string;
  detail: string;
  severity: ScanSeverity;
};

export type FileScanReport = {
  name: string;
  size: number;
  hash: string;
  detectedType: string;
  extension: string;
  entropy: number;
  score: number;
  verdict: "خطورة مرتفعة" | "يحتاج حذرًا" | "لا مؤشرات واضحة";
  findings: ScanFinding[];
  archiveEntries: string[];
  scannedAt: string;
};

export type AuthStatus = "pass" | "fail" | "softfail" | "neutral" | "none" | "unknown" | "error";

export type EmailScanReport = {
  subject: string;
  from: string;
  replyTo: string;
  returnPath: string;
  date: string;
  auth: { spf: AuthStatus; dkim: AuthStatus; dmarc: AuthStatus };
  score: number;
  verdict: "خطورة مرتفعة" | "يحتاج تحققًا" | "لا مؤشرات قوية";
  findings: ScanFinding[];
  links: string[];
  attachments: string[];
  headerPresent: boolean;
};

const severityWeight = { high: 30, medium: 16, low: 7 } as const;
const dangerousExtensions = new Set(["exe", "dll", "scr", "com", "msi", "hta", "cpl", "pif", "apk"]);
const scriptExtensions = new Set(["bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "sh", "jar", "lnk", "reg"]);
const archiveExtensions = new Set(["zip", "rar", "7z", "iso", "img", "gz", "bz2", "xz", "tar"]);
const macroExtensions = new Set(["docm", "xlsm", "pptm", "xlam", "dotm", "xltm", "potm", "ppam"]);

function extensionOf(name: string) {
  const clean = name.toLowerCase().split(/[?#]/)[0];
  const dot = clean.lastIndexOf(".");
  return dot >= 0 ? clean.slice(dot + 1) : "";
}

function hasPrefix(bytes: Uint8Array, signature: number[]) {
  return signature.every((value, index) => bytes[index] === value);
}

function detectFileType(bytes: Uint8Array): { label: string; extensions: Set<string> } {
  if (hasPrefix(bytes, [0x4d, 0x5a])) return { label: "برنامج Windows تنفيذي (PE)", extensions: new Set(["exe", "dll", "scr", "com", "cpl"]) };
  if (hasPrefix(bytes, [0x7f, 0x45, 0x4c, 0x46])) return { label: "برنامج Linux تنفيذي (ELF)", extensions: new Set(["elf", "bin", "so"]) };
  if (hasPrefix(bytes, [0xcf, 0xfa, 0xed, 0xfe]) || hasPrefix(bytes, [0xca, 0xfe, 0xba, 0xbe])) return { label: "برنامج macOS تنفيذي", extensions: new Set(["bin", "dylib", "app"]) };
  if (hasPrefix(bytes, [0x25, 0x50, 0x44, 0x46])) return { label: "مستند PDF", extensions: new Set(["pdf"]) };
  if (hasPrefix(bytes, [0x50, 0x4b, 0x03, 0x04]) || hasPrefix(bytes, [0x50, 0x4b, 0x05, 0x06])) {
    return { label: "حاوية ZIP / مستند Office حديث", extensions: new Set(["zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp", "jar", "apk"]) };
  }
  if (hasPrefix(bytes, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return { label: "مستند Office قديم / حاوية OLE", extensions: new Set(["doc", "xls", "ppt", "msi"]) };
  if (hasPrefix(bytes, [0x89, 0x50, 0x4e, 0x47])) return { label: "صورة PNG", extensions: new Set(["png"]) };
  if (hasPrefix(bytes, [0xff, 0xd8, 0xff])) return { label: "صورة JPEG", extensions: new Set(["jpg", "jpeg"]) };
  if (hasPrefix(bytes, [0x47, 0x49, 0x46, 0x38])) return { label: "صورة GIF", extensions: new Set(["gif"]) };
  if (hasPrefix(bytes, [0x52, 0x61, 0x72, 0x21])) return { label: "أرشيف RAR", extensions: new Set(["rar"]) };
  if (hasPrefix(bytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { label: "أرشيف 7-Zip", extensions: new Set(["7z"]) };
  return { label: "نوع غير معروف من البصمة", extensions: new Set() };
}

function sampleText(bytes: Uint8Array) {
  const limit = 2 * 1024 * 1024;
  const decoder = new TextDecoder("latin1");
  if (bytes.length <= limit) return decoder.decode(bytes);
  const head = decoder.decode(bytes.subarray(0, Math.floor(limit * 0.75)));
  const tail = decoder.decode(bytes.subarray(bytes.length - Math.floor(limit * 0.25)));
  return `${head}\n${tail}`;
}

function calculateEntropy(bytes: Uint8Array) {
  if (!bytes.length) return 0;
  const sample = bytes.subarray(0, Math.min(bytes.length, 1024 * 1024));
  const counts = new Uint32Array(256);
  for (const byte of sample) counts[byte] += 1;
  let entropy = 0;
  for (const count of counts) {
    if (!count) continue;
    const probability = count / sample.length;
    entropy -= probability * Math.log2(probability);
  }
  return Number(entropy.toFixed(2));
}

function readZipDirectory(bytes: Uint8Array) {
  const entries: string[] = [];
  let encrypted = false;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let index = 0; index + 46 <= bytes.length && entries.length < 500; index += 1) {
    if (view.getUint32(index, true) !== 0x02014b50) continue;
    const flags = view.getUint16(index + 8, true);
    const nameLength = view.getUint16(index + 28, true);
    const extraLength = view.getUint16(index + 30, true);
    const commentLength = view.getUint16(index + 32, true);
    const end = index + 46 + nameLength;
    if (end > bytes.length) break;
    const name = new TextDecoder().decode(bytes.subarray(index + 46, end));
    entries.push(name);
    if ((flags & 0x1) === 0x1) encrypted = true;
    index = end + extraLength + commentLength - 1;
  }
  return { entries, encrypted };
}

async function sha256Hex(buffer: ArrayBuffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function scanFile(file: File): Promise<FileScanReport> {
  if (file.size > 25 * 1024 * 1024) throw new Error("الحد الحالي للفحص المحلي 25 م.ب لكل ملف");
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const extension = extensionOf(file.name);
  const detected = detectFileType(bytes);
  const findings: ScanFinding[] = [];
  const add = (title: string, detail: string, severity: ScanSeverity) => {
    if (!findings.some((finding) => finding.title === title)) findings.push({ title, detail, severity });
  };

  if (dangerousExtensions.has(extension)) add("ملف تنفيذي", "هذا النوع قادر على تشغيل تعليمات برمجية؛ لا تفتحه إلا من مصدر موثوق وبعد فحص متخصص.", "high");
  if (scriptExtensions.has(extension)) add("سكريبت أو اختصار قابل للتنفيذ", "قد ينفذ أوامر على الجهاز حتى لو بدا صغيرًا أو غير ضار.", "high");
  if (macroExtensions.has(extension)) add("مستند يسمح بوحدات ماكرو", "لا تفعّل المحتوى أو الماكرو قبل التحقق من المرسل والغرض.", "medium");
  if (/\.(?:pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|txt)\.(?:exe|scr|com|bat|cmd|ps1|vbs|js|jar|lnk|msi)$/i.test(file.name)) {
    add("امتداد مزدوج مضلل", "قد يحاول الاسم إظهار الملف كمستند أو صورة بينما امتداده الحقيقي قابل للتنفيذ.", "high");
  }
  if (/\s\.(?:exe|scr|com|bat|cmd|ps1|vbs|js)$/i.test(file.name) || /[\u202a-\u202e\u2066-\u2069]/u.test(file.name)) {
    add("اسم ملف مموّه", "يحتوي الاسم على مسافة أو محرف اتجاه قد يخفي الامتداد الحقيقي.", "high");
  }
  if (detected.extensions.size && extension && !detected.extensions.has(extension)) {
    add("عدم تطابق النوع والامتداد", `البصمة الداخلية تشير إلى «${detected.label}» بينما الامتداد .${extension}.`, detected.label.includes("تنفيذي") ? "high" : "medium");
  }

  const text = sampleText(bytes);
  if (detected.label === "مستند PDF") {
    if (/\/(?:JavaScript|JS)\b/i.test(text)) add("JavaScript داخل PDF", "قد يحتوي المستند على شفرة تعمل عند فتحه في بعض القارئات.", "high");
    if (/\/(?:OpenAction|Launch)\b/i.test(text)) add("إجراء تلقائي داخل PDF", "المستند يطلب تنفيذ إجراء عند الفتح أو تشغيل ملف خارجي.", "high");
    if (/\/(?:EmbeddedFile|Filespec)\b/i.test(text)) add("ملف مضمّن داخل PDF", "تحقق من أي مرفق داخلي قبل استخراجه أو تشغيله.", "medium");
  }

  let archiveEntries: string[] = [];
  if (detected.label.includes("ZIP")) {
    const zip = readZipDirectory(bytes);
    archiveEntries = zip.entries;
    if (zip.encrypted) add("أرشيف مشفر جزئيًا", "لا يستطيع الفحص المحلي قراءة محتوى العناصر المشفرة؛ يلزم فحصها بعد فكها في بيئة آمنة.", "medium");
    if (archiveEntries.some((name) => /(?:^|\/)vbaProject\.bin$/i.test(name))) add("وحدات ماكرو داخل المستند", "عُثر على مشروع VBA داخل الحاوية؛ لا تفعّل الماكرو دون تحقق مستقل.", "high");
    if (archiveEntries.some((name) => dangerousExtensions.has(extensionOf(name)) || scriptExtensions.has(extensionOf(name)))) {
      add("عنصر قابل للتنفيذ داخل الأرشيف", "يحتوي الأرشيف على برنامج أو سكريبت؛ استخرجه فقط في بيئة معزولة وافحصه بأداة متخصصة.", "high");
    }
    if (archiveEntries.some((name) => /(?:^|\/)\.\.(?:\/|\\)/.test(name) || name.startsWith("/"))) {
      add("مسار أرشيف غير آمن", "توجد أسماء قد تحاول الكتابة خارج مجلد الاستخراج (path traversal).", "high");
    }
    if (!archiveEntries.length) add("تعذر قراءة فهرس الأرشيف", "قد يكون الأرشيف تالفًا أو بصيغة لا يقرأها هذا الفحص الاستدلالي.", "low");
  }

  if (detected.label.includes("OLE") && /(?:VBA|Macros|AutoOpen|Document_Open|Workbook_Open)/i.test(text)) {
    add("مؤشرات ماكرو في مستند قديم", "ظهرت سلاسل مرتبطة بـ VBA أو التشغيل التلقائي؛ تعامل معه كمستند مرتفع الخطورة.", "high");
  }

  const entropy = calculateEntropy(bytes);
  if (entropy >= 7.75 && !["jpg", "jpeg", "png", "gif", "zip", "rar", "7z", "gz", "mp4", "mp3"].includes(extension)) {
    add("محتوى عالي العشوائية", "قد يكون الملف مضغوطًا أو مشفرًا أو مموّهًا؛ هذه إشارة ضعيفة وليست حكمًا بالضرر.", "low");
  }

  const score = Math.min(100, findings.reduce((sum, finding) => sum + severityWeight[finding.severity], 0));
  const verdict = score >= 60 ? "خطورة مرتفعة" : score >= 20 ? "يحتاج حذرًا" : "لا مؤشرات واضحة";
  return {
    name: file.name,
    size: file.size,
    hash: await sha256Hex(buffer),
    detectedType: detected.label,
    extension: extension || "بلا امتداد",
    entropy,
    score,
    verdict,
    findings,
    archiveEntries: archiveEntries.slice(0, 12),
    scannedAt: new Date().toISOString(),
  };
}

function decodeMimeWords(value: string) {
  return value.replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi, (_match, charset: string, encoding: string, content: string) => {
    try {
      let bytes: Uint8Array;
      if (encoding.toLowerCase() === "b") {
        const binary = atob(content);
        bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
      } else {
        const decoded = content.replace(/_/g, " ").replace(/=([0-9a-f]{2})/gi, (_part: string, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
        bytes = Uint8Array.from(decoded, (char) => char.charCodeAt(0));
      }
      const normalized = /utf-?8/i.test(charset) ? "utf-8" : "windows-1252";
      return new TextDecoder(normalized).decode(bytes);
    } catch {
      return content;
    }
  });
}

function parseEmail(raw: string) {
  const boundary = raw.search(/\r?\n\r?\n/);
  const headerPart = boundary >= 0 ? raw.slice(0, boundary) : "";
  const body = boundary >= 0 ? raw.slice(boundary).replace(/^\r?\n\r?\n/, "") : raw;
  const unfolded = headerPart.replace(/\r?\n[ \t]+/g, " ");
  const headers = new Map<string, string[]>();
  for (const line of unfolded.split(/\r?\n/)) {
    const match = line.match(/^([\w-]+):\s*(.*)$/);
    if (!match) continue;
    const key = match[1].toLowerCase();
    headers.set(key, [...(headers.get(key) || []), match[2]]);
  }
  const get = (name: string) => decodeMimeWords((headers.get(name.toLowerCase()) || []).join(" "));
  return { headers, get, body, headerPresent: headers.has("from") || headers.has("subject") || headers.has("received") };
}

function addressDomain(value: string) {
  const matches = Array.from(value.matchAll(/[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})/gi));
  return matches.at(-1)?.[1]?.toLowerCase() || "";
}

function authStatus(value: string, protocol: "spf" | "dkim" | "dmarc"): AuthStatus {
  const match = value.match(new RegExp(`\\b${protocol}=(pass|fail|softfail|neutral|none|temperror|permerror)\\b`, "i"));
  if (!match) return "unknown";
  const status = match[1].toLowerCase();
  if (status === "temperror" || status === "permerror") return "error";
  return status as AuthStatus;
}

function attachmentNames(raw: string) {
  const names = new Set<string>();
  const pattern = /(?:filename|name)\*?\s*=\s*(?:"([^"]+)"|([^;\r\n]+))/gi;
  for (const match of raw.matchAll(pattern)) {
    let name = (match[1] || match[2] || "").trim();
    name = name.replace(/^utf-8''/i, "");
    try { name = decodeURIComponent(name); } catch { /* Keep the original encoded name. */ }
    name = decodeMimeWords(name);
    if (name) names.add(name);
  }
  return Array.from(names).slice(0, 30);
}

function cleanEmailBody(body: string) {
  return body
    .replace(/^[-A-Za-z0-9+/=]{100,}\r?$/gm, "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .slice(0, 300_000);
}

function mapThreatReasons(report: ThreatReport): ScanFinding[] {
  return report.reasons.map((reason) => ({ title: reason.title, detail: reason.detail, severity: reason.severity }));
}

export function analyzeEmail(raw: string): EmailScanReport {
  const parsed = parseEmail(raw);
  const subject = parsed.get("subject") || "بلا موضوع";
  const from = parsed.get("from") || "غير متاح";
  const replyTo = parsed.get("reply-to") || "غير متاح";
  const returnPath = parsed.get("return-path") || "غير متاح";
  const authentication = [...(parsed.headers.get("authentication-results") || []), ...(parsed.headers.get("arc-authentication-results") || []), ...(parsed.headers.get("received-spf") || [])].join(" ");
  const auth = {
    spf: authStatus(authentication, "spf"),
    dkim: authStatus(authentication, "dkim"),
    dmarc: authStatus(authentication, "dmarc"),
  };
  const findings: ScanFinding[] = [];
  const add = (title: string, detail: string, severity: ScanSeverity) => {
    if (!findings.some((finding) => finding.title === title)) findings.push({ title, detail, severity });
  };

  const fromDomain = addressDomain(from);
  const replyDomain = addressDomain(replyTo);
  const returnDomain = addressDomain(returnPath);
  if (!parsed.headerPresent) add("لا توجد ترويسات بريد", "تم تحليل النص كمحتوى رسالة فقط؛ ارفع ملف .eml أو الصق «إظهار الأصل» لفحص المرسل والمصادقة.", "medium");
  if (fromDomain && replyDomain && fromDomain !== replyDomain) add("اختلاف نطاق الرد", `الرسالة تظهر من ${fromDomain} لكن الرد يتجه إلى ${replyDomain}.`, "high");
  if (fromDomain && returnDomain && fromDomain !== returnDomain) add("اختلاف مسار الإرجاع", `نطاق From هو ${fromDomain} بينما Return-Path هو ${returnDomain}؛ قد يكون مشروعًا في خدمات الإرسال لكنه يحتاج تحققًا.`, "medium");

  for (const [protocol, status] of Object.entries(auth) as ["spf" | "dkim" | "dmarc", AuthStatus][]) {
    const label = protocol.toUpperCase();
    if (status === "fail") add(`فشل ${label}`, `ترويسة الخادم تسجل فشل تحقق ${label}.`, "high");
    if (status === "softfail" || status === "error") add(`مشكلة في ${label}`, `نتيجة ${label} هي ${status} وليست نجاحًا صريحًا.`, "medium");
  }
  if (parsed.headerPresent && auth.spf === "unknown" && auth.dkim === "unknown" && auth.dmarc === "unknown") {
    add("نتائج المصادقة غير موجودة", "لا تحتوي النسخة الملصقة على Authentication-Results؛ لا يمكن إثبات SPF أو DKIM أو DMARC محليًا.", "low");
  }
  if (auth.spf !== "pass" && auth.dkim !== "pass" && parsed.headerPresent) {
    add("لا يوجد نجاح مصادقة ظاهر", "لم يظهر نجاح صريح لـ SPF أو DKIM في الترويسات المتاحة؛ تعامل بحذر وتحقق عبر مزود البريد.", "medium");
  }

  const attachments = attachmentNames(raw);
  for (const name of attachments) {
    const extension = extensionOf(name);
    if (dangerousExtensions.has(extension) || scriptExtensions.has(extension)) add("مرفق قابل للتنفيذ", `المرفق «${name}» قد يشغّل تعليمات على الجهاز.`, "high");
    if (macroExtensions.has(extension)) add("مرفق Office مع ماكرو", `المرفق «${name}» يسمح بوحدات ماكرو؛ لا تفعّل المحتوى.`, "high");
    if (archiveExtensions.has(extension)) add("مرفق أرشيف", `المرفق «${name}» يخفي ملفات داخله؛ افحصها منفردة قبل الفتح.`, "medium");
    if (/\.(?:pdf|docx?|xlsx?|jpg|png|txt)\.(?:exe|scr|bat|cmd|js|vbs|ps1|msi)$/i.test(name) || /[\u202a-\u202e\u2066-\u2069]/u.test(name)) {
      add("اسم مرفق مضلل", `اسم «${name}» يستخدم امتدادًا مزدوجًا أو محارف اتجاه.`, "high");
    }
  }

  const body = cleanEmailBody(parsed.body);
  if (/<(?:form|iframe)\b|javascript:/i.test(body)) add("محتوى HTML نشط", "تحتوي الرسالة على نموذج أو إطار أو رابط JavaScript؛ لا تتفاعل معه.", "high");
  if (/data:text\/html|data:application\//i.test(body)) add("محتوى مضمن غير معتاد", "ظهرت وصلة data: قد تُستخدم لإخفاء صفحة أو ملف داخل الرسالة.", "medium");

  const threat = analyzeThreat(`${subject}\n${body}`);
  for (const finding of mapThreatReasons(threat)) add(finding.title, finding.detail, finding.severity);
  const score = Math.min(100, findings.reduce((sum, finding) => sum + severityWeight[finding.severity], 0));
  const verdict = score >= 60 ? "خطورة مرتفعة" : score >= 22 ? "يحتاج تحققًا" : "لا مؤشرات قوية";
  return {
    subject,
    from,
    replyTo,
    returnPath,
    date: parsed.get("date") || "غير متاح",
    auth,
    score,
    verdict,
    findings,
    links: threat.links.slice(0, 20),
    attachments,
    headerPresent: parsed.headerPresent,
  };
}
