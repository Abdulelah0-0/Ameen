export type SocScenarioId = "suspicious-script" | "password-spray" | "ransomware" | "cloud-token";
export type SocSeverity = "critical" | "high" | "medium" | "low";
export type SocAlertStatus = "new" | "investigating" | "benign" | "incident";
export type EndpointStatus = "healthy" | "at-risk" | "isolated";
export type PlaybookStepStatus = "pending" | "awaiting" | "done" | "skipped";

export type SocScenario = {
  id: SocScenarioId;
  title: string;
  shortTitle: string;
  description: string;
  objective: string;
  difficulty: "مبتدئ" | "متوسط" | "متقدم";
  technique: string;
  telemetry: string[];
};

export type SocEvent = {
  id: string;
  sequence: number;
  time: string;
  source: "EDR" | "Identity" | "Network" | "Email" | "Cloud";
  category: "process" | "network" | "file" | "authentication" | "email" | "cloud";
  action: string;
  host: string;
  user: string;
  severity: SocSeverity;
  summary: string;
  detail: string;
  technique: string;
  fields: Record<string, string | number | boolean>;
};

export type DetectionRule = {
  id: string;
  title: string;
  description: string;
  severity: SocSeverity;
  technique: string;
  dataSources: string[];
  playbookId: string;
};

export type SocAlert = {
  id: string;
  ruleId: string;
  title: string;
  description: string;
  severity: SocSeverity;
  score: number;
  technique: string;
  host: string;
  user: string;
  eventIds: string[];
  status: SocAlertStatus;
  playbookId: string;
};

export type LabEndpoint = {
  id: string;
  hostname: string;
  os: string;
  user: string;
  status: EndpointStatus;
  risk: number;
  lastSeen: string;
  sensor: string;
};

export type PlaybookStep = {
  id: string;
  title: string;
  description: string;
  mode: "automatic" | "approval";
  action: "enrich" | "preserve" | "isolate" | "revoke" | "block" | "notify" | "recover";
};

export type PlaybookRunStep = PlaybookStep & {
  status: PlaybookStepStatus;
};

export type PlaybookRun = {
  id: string;
  alertId: string;
  playbookId: string;
  title: string;
  status: "running" | "completed";
  steps: PlaybookRunStep[];
  audit: string[];
};

export const SOC_SCENARIOS: SocScenario[] = [
  {
    id: "suspicious-script",
    title: "سلسلة PowerShell مشبوهة",
    shortTitle: "تنفيذ طرفي",
    description: "مستند يطلق مفسر أوامر بوسيط مشفّر، ثم اتصال خارجي وإنشاء مهمة دائمة.",
    objective: "اربط شجرة العمليات بالشبكة والاستمرارية، ثم قرر هل تعزل الجهاز.",
    difficulty: "مبتدئ",
    technique: "T1059.001",
    telemetry: ["Process creation", "Network connection", "Scheduled task"],
  },
  {
    id: "password-spray",
    title: "Password Spraying ثم دخول ناجح",
    shortTitle: "تهديد هوية",
    description: "عنوان واحد يفشل عبر حسابات متعددة ثم ينجح على حساب واحد خارج النمط المعتاد.",
    objective: "اكتشف الارتباط بين الحسابات بدل تحليل كل فشل منفردًا.",
    difficulty: "متوسط",
    technique: "T1110.003",
    telemetry: ["Sign-in failures", "Source IP", "Successful sign-in"],
  },
  {
    id: "ransomware",
    title: "سلوك فدية سريع الانتشار",
    shortTitle: "احتواء حرج",
    description: "تغييرات جماعية للملفات ومحاولة عبث بالحماية والنسخ الاحتياطية على جهاز مالي.",
    objective: "وازن بين سرعة العزل وحفظ الأدلة واستمرارية الخدمة.",
    difficulty: "متقدم",
    technique: "T1486",
    telemetry: ["Mass file changes", "Protection tamper", "Backup access"],
  },
  {
    id: "cloud-token",
    title: "رمز سحابي مسروق",
    shortTitle: "سحابة وبريد",
    description: "استخدام جلسة من موقع غير معتاد، ثم إنشاء قاعدة بريد وتحميل ملفات حساسة.",
    objective: "اربط هوية السحابة والبريد والملفات ثم ألغِ الجلسات بأمان.",
    difficulty: "متوسط",
    technique: "T1528",
    telemetry: ["Cloud sign-in", "Mailbox rule", "Bulk download"],
  },
];

const EVENTS: Record<SocScenarioId, SocEvent[]> = {
  "suspicious-script": [
    { id: "ps-1", sequence: 1, time: "09:14:02", source: "EDR", category: "process", action: "document_open", host: "FIN-LAP-07", user: "n.alqahtani", severity: "low", summary: "فتح مستند فاتورة من البريد", detail: "word-processor.exe فتح invoice-review.docm", technique: "T1204.002", fields: { process: "word-processor.exe", parent: "mail-client.exe", signed: true } },
    { id: "ps-2", sequence: 2, time: "09:14:07", source: "EDR", category: "process", action: "encoded_script", host: "FIN-LAP-07", user: "n.alqahtani", severity: "high", summary: "مفسر أوامر انطلق من تطبيق مكتبي", detail: "تم رصد وسيط مشفّر دون عرض المحتوى التنفيذي داخل المختبر", technique: "T1059.001", fields: { process: "powershell.exe", parent: "word-processor.exe", encoded: true, signed: true } },
    { id: "ps-3", sequence: 3, time: "09:14:09", source: "Network", category: "network", action: "outbound_connection", host: "FIN-LAP-07", user: "n.alqahtani", severity: "medium", summary: "اتصال خارجي نادر من مفسر الأوامر", detail: "وجهة توثيقية 198.51.100.24 عبر TLS", technique: "T1071.001", fields: { destinationIp: "198.51.100.24", destinationPort: 443, process: "powershell.exe", prevalence: "rare" } },
    { id: "ps-4", sequence: 4, time: "09:14:12", source: "EDR", category: "file", action: "executable_write", host: "FIN-LAP-07", user: "n.alqahtani", severity: "high", summary: "كتابة ملف تنفيذي في مسار مؤقت", detail: "SHA-256 تجريبي: 4f3a…9c21", technique: "T1105", fields: { path: "C:\\Users\\Public\\Temp\\update-helper.bin", hash: "4f3a-demo-9c21", signer: "unsigned" } },
    { id: "ps-5", sequence: 5, time: "09:14:18", source: "EDR", category: "process", action: "scheduled_task_create", host: "FIN-LAP-07", user: "n.alqahtani", severity: "high", summary: "إنشاء مهمة تشغيل عند تسجيل الدخول", detail: "مهمة باسم Update Health Check تشير إلى المسار المؤقت", technique: "T1053.005", fields: { taskName: "Update Health Check", creator: "powershell.exe" } },
    { id: "ps-6", sequence: 6, time: "09:14:25", source: "Identity", category: "authentication", action: "token_refresh", host: "FIN-LAP-07", user: "n.alqahtani", severity: "low", summary: "تحديث جلسة المستخدم", detail: "نشاط طبيعي لكنه يحدد الجلسات التي قد تتطلب الإلغاء", technique: "T1078", fields: { sessionId: "demo-session-17", mfa: true } },
  ],
  "password-spray": [
    ...["a.ali", "s.saleh", "m.nasser", "r.fahad", "l.mohammed"].map((user, index): SocEvent => ({ id: `spray-${index + 1}`, sequence: index + 1, time: `10:22:${String(10 + index * 4).padStart(2, "0")}`, source: "Identity", category: "authentication", action: "login_failure", host: "IDP-CLOUD", user, severity: "medium", summary: "فشل تسجيل دخول بكلمة مرور", detail: "المصدر نفسه يستهدف حسابات متعددة", technique: "T1110.003", fields: { sourceIp: "203.0.113.42", reason: "bad_password", country: "غير معتاد", mfaReached: false } })),
    { id: "spray-6", sequence: 6, time: "10:22:36", source: "Identity", category: "authentication", action: "login_success", host: "IDP-CLOUD", user: "r.fahad", severity: "high", summary: "دخول ناجح بعد سلسلة الإخفاقات", detail: "الجهاز غير معروف ولم تُستكمل مصادقة مقاومة للتصيد", technique: "T1078", fields: { sourceIp: "203.0.113.42", deviceKnown: false, phishingResistantMfa: false } },
    { id: "spray-7", sequence: 7, time: "10:24:01", source: "Cloud", category: "cloud", action: "privileged_page_view", host: "ADMIN-PORTAL", user: "r.fahad", severity: "high", summary: "فتح بوابة إدارية بعد الدخول", detail: "أول زيارة إدارية لهذا المستخدم خلال 30 يومًا", technique: "T1078", fields: { sourceIp: "203.0.113.42", role: "billing-reader" } },
  ],
  ransomware: [
    { id: "ran-1", sequence: 1, time: "11:03:12", source: "EDR", category: "process", action: "unsigned_process", host: "FIN-LAP-07", user: "svc-finance", severity: "high", summary: "عملية غير موقعة بدأت من مجلد تنزيلات", detail: "اسم العملية غير شائع ولم يُرصد سابقًا في الجهة", technique: "T1204.002", fields: { process: "document-viewer-update.bin", prevalence: "first_seen", signer: "unsigned" } },
    { id: "ran-2", sequence: 2, time: "11:03:18", source: "EDR", category: "file", action: "mass_file_change", host: "FIN-LAP-07", user: "svc-finance", severity: "critical", summary: "تعديل جماعي سريع للملفات", detail: "864 ملفًا خلال 42 ثانية وامتداد جديد غير معتاد", technique: "T1486", fields: { fileCount: 864, seconds: 42, extension: ".locked-demo" } },
    { id: "ran-3", sequence: 3, time: "11:03:21", source: "EDR", category: "process", action: "security_tamper", host: "FIN-LAP-07", user: "svc-finance", severity: "critical", summary: "محاولة تعطيل حماية نقطة النهاية", detail: "الحماية من العبث منعت التغيير وسجلت الطلب", technique: "T1562.001", fields: { blocked: true, control: "tamper_protection" } },
    { id: "ran-4", sequence: 4, time: "11:03:25", source: "EDR", category: "file", action: "backup_tamper", host: "FIN-LAP-07", user: "svc-finance", severity: "critical", summary: "محاولة الوصول إلى كتالوج النسخ", detail: "تم منع العملية قبل تعديل النسخة غير القابلة للتغيير", technique: "T1490", fields: { blocked: true, immutableCopy: true } },
    { id: "ran-5", sequence: 5, time: "11:03:29", source: "Network", category: "network", action: "lateral_scan", host: "FIN-LAP-07", user: "svc-finance", severity: "high", summary: "اتصالات متتابعة نحو مشاركات داخلية", detail: "12 وجهة خلال 8 ثوانٍ؛ تم الحد منها بسياسة التجزئة", technique: "T1021.002", fields: { targets: 12, blocked: 10, segment: "finance" } },
  ],
  "cloud-token": [
    { id: "cloud-1", sequence: 1, time: "13:41:08", source: "Cloud", category: "authentication", action: "token_signin", host: "CLOUD-IDP", user: "h.almotairi", severity: "high", summary: "استخدام جلسة من موقع غير معتاد", detail: "الانتقال الجغرافي غير ممكن مقارنة بآخر جلسة موثوقة", technique: "T1528", fields: { sourceIp: "192.0.2.88", geoVelocity: true, deviceKnown: false } },
    { id: "cloud-2", sequence: 2, time: "13:42:14", source: "Email", category: "email", action: "mailbox_rule_create", host: "MAIL-CLOUD", user: "h.almotairi", severity: "high", summary: "إنشاء قاعدة لإخفاء رسائل الأمان", detail: "تنقل الرسائل التي تحتوي كلمات تنبيه إلى مجلد غير ظاهر", technique: "T1114.003", fields: { ruleName: "Archive notices", externalForwarding: false } },
    { id: "cloud-3", sequence: 3, time: "13:44:30", source: "Cloud", category: "cloud", action: "bulk_download", host: "FILES-CLOUD", user: "h.almotairi", severity: "high", summary: "تنزيل جماعي من مستودع العقود", detail: "1.8 غ.ب خلال ثلاث دقائق مقابل خط أساس 40 م.ب", technique: "T1530", fields: { megabytes: 1843, baselineMegabytes: 40, files: 226 } },
    { id: "cloud-4", sequence: 4, time: "13:45:06", source: "Cloud", category: "cloud", action: "consent_attempt", host: "CLOUD-IDP", user: "h.almotairi", severity: "critical", summary: "طلب منح تطبيق صلاحية قراءة ملفات", detail: "تم تعليق الموافقة بانتظار مسؤول الهوية", technique: "T1098.003", fields: { app: "Document Sync Demo", blocked: true, highPrivilege: true } },
  ],
};

export const DETECTION_RULES: DetectionRule[] = [
  { id: "AMN-EDR-101", title: "مفسر أوامر مشفّر من تطبيق مكتبي", description: "يربط علاقة الأب والابن مع اتصال خارجي أو استمرارية على الجهاز نفسه.", severity: "high", technique: "T1059.001", dataSources: ["EDR process", "Network"], playbookId: "endpoint-containment" },
  { id: "AMN-IAM-201", title: "Password Spray متعدد الحسابات", description: "خمسة إخفاقات أو أكثر من مصدر واحد عبر أربعة حسابات أو أكثر.", severity: "high", technique: "T1110.003", dataSources: ["Identity sign-in"], playbookId: "identity-containment" },
  { id: "AMN-RAN-301", title: "تشفير جماعي مع عبث بالحماية", description: "تغييرات كثيفة للملفات تتزامن مع عبث بالحماية أو النسخ.", severity: "critical", technique: "T1486", dataSources: ["EDR file", "EDR process", "Network"], playbookId: "ransomware-containment" },
  { id: "AMN-CLD-401", title: "إساءة استخدام جلسة سحابية", description: "موقع غير ممكن يتبعه تغيير بريد أو تنزيل جماعي أو طلب صلاحية.", severity: "high", technique: "T1528", dataSources: ["Cloud identity", "Email", "Cloud audit"], playbookId: "cloud-session-containment" },
];

const PLAYBOOKS: Record<string, { title: string; steps: PlaybookStep[] }> = {
  "endpoint-containment": { title: "احتواء نشاط طرفي مشبوه", steps: [
    { id: "enrich", title: "جمع سياق العملية والمؤشر", description: "ربط المستخدم والجهاز والبصمة والاتصالات دون تغيير الأصل.", mode: "automatic", action: "enrich" },
    { id: "preserve", title: "حفظ الأدلة ذات الصلة", description: "تجميد قائمة الأحداث والبصمات المرتبطة بالحالة.", mode: "automatic", action: "preserve" },
    { id: "isolate", title: "عزل الجهاز عن الشبكة", description: "إجراء عالي الأثر يحتاج موافقة محلل؛ الاتصال بوحدة الإدارة يبقى متاحًا في المنتج الحقيقي.", mode: "approval", action: "isolate" },
    { id: "block", title: "حظر المؤشر التجريبي", description: "إضافة البصمة والوجهة إلى قائمة الحظر المحاكية.", mode: "automatic", action: "block" },
    { id: "notify", title: "إشعار قائد الاستجابة", description: "إنشاء سجل تدقيق وإشعار فريق الحادث.", mode: "automatic", action: "notify" },
  ] },
  "identity-containment": { title: "احتواء اختراق هوية", steps: [
    { id: "enrich", title: "ربط محاولات الدخول", description: "تجميع الحسابات والمصدر والجهاز ونتائج MFA.", mode: "automatic", action: "enrich" },
    { id: "revoke", title: "إلغاء الجلسات النشطة", description: "يحتاج موافقة لأن الإجراء قد يوقف عمل المستخدم.", mode: "approval", action: "revoke" },
    { id: "block", title: "حظر المصدر مؤقتًا", description: "حظر محاكى محدود المدة مع تسجيل السبب.", mode: "automatic", action: "block" },
    { id: "notify", title: "إشعار فريق الهوية", description: "طلب تحقق آمن وإعادة ضبط عند ثبوت الاختراق.", mode: "automatic", action: "notify" },
  ] },
  "ransomware-containment": { title: "احتواء فدية حرجة", steps: [
    { id: "enrich", title: "تحديد نطاق الانتشار", description: "ربط تغييرات الملفات والاتصالات والأجهزة المجاورة.", mode: "automatic", action: "enrich" },
    { id: "preserve", title: "حفظ الأدلة الحرجة", description: "تسجيل العمليات والبصمات والتسلسل قبل الاحتواء.", mode: "automatic", action: "preserve" },
    { id: "isolate", title: "عزل نقطة النهاية", description: "موافقة محلل مطلوبة لتجنب عزل أصل حرج بالخطأ.", mode: "approval", action: "isolate" },
    { id: "revoke", title: "تعطيل جلسة الحساب الخدمي", description: "موافقة ثانية بسبب أثرها على الخدمة المالية.", mode: "approval", action: "revoke" },
    { id: "recover", title: "حماية مسار الاستعادة", description: "التحقق من النسخة غير القابلة للتغيير وفتح مسار BCP/DR.", mode: "automatic", action: "recover" },
    { id: "notify", title: "تصعيد حادث حرج", description: "إشعار قائد الحادث ومالك الخدمة مع سجل زمني.", mode: "automatic", action: "notify" },
  ] },
  "cloud-session-containment": { title: "احتواء جلسة سحابية", steps: [
    { id: "enrich", title: "جمع سياق الهوية والسحابة", description: "ربط الموقع والجهاز والتطبيقات والملفات والبريد.", mode: "automatic", action: "enrich" },
    { id: "revoke", title: "إلغاء الرمز والجلسات", description: "يتطلب موافقة محلل الهوية قبل التنفيذ.", mode: "approval", action: "revoke" },
    { id: "block", title: "إيقاف التطبيق المشبوه", description: "منع الموافقة وحظر التطبيق داخل المحاكاة.", mode: "automatic", action: "block" },
    { id: "recover", title: "مراجعة قواعد البريد والملفات", description: "إزالة التغييرات غير المصرحة وتحديد نطاق التنزيل.", mode: "automatic", action: "recover" },
    { id: "notify", title: "إشعار مالك البيانات", description: "توثيق القرار وبدء تقييم أثر التسرب.", mode: "automatic", action: "notify" },
  ] },
};

export function getScenarioEvents(id: SocScenarioId): SocEvent[] {
  return EVENTS[id].map((event) => ({ ...event, fields: { ...event.fields } }));
}

export function getLabEndpoints(id: SocScenarioId): LabEndpoint[] {
  const riskyHost = id === "suspicious-script" || id === "ransomware" ? "FIN-LAP-07" : "";
  return [
    { id: "ep-1", hostname: "FIN-LAP-07", os: "Windows 11", user: id === "ransomware" ? "svc-finance" : "n.alqahtani", status: riskyHost ? "at-risk" : "healthy", risk: riskyHost ? (id === "ransomware" ? 96 : 78) : 8, lastSeen: "الآن", sensor: "Ameen EDR Demo 1.4" },
    { id: "ep-2", hostname: "HR-LAP-12", os: "Windows 11", user: "s.saleh", status: "healthy", risk: 6, lastSeen: "قبل دقيقة", sensor: "Ameen EDR Demo 1.4" },
    { id: "ep-3", hostname: "DC-01", os: "Windows Server", user: "SYSTEM", status: "healthy", risk: 12, lastSeen: "الآن", sensor: "Ameen EDR Demo 1.4" },
  ];
}

function matchedEventIds(ruleId: string, events: SocEvent[]): string[] {
  if (ruleId === "AMN-EDR-101") {
    const trigger = events.find((event) => event.action === "encoded_script" && event.fields.encoded === true);
    return trigger ? events.filter((event) => event.host === trigger.host && ["process", "network", "file"].includes(event.category)).map((event) => event.id) : [];
  }
  if (ruleId === "AMN-IAM-201") {
    const failures = events.filter((event) => event.action === "login_failure");
    const sources = new Map<string, SocEvent[]>();
    failures.forEach((event) => { const source = String(event.fields.sourceIp ?? "unknown"); sources.set(source, [...(sources.get(source) ?? []), event]); });
    const match = [...sources.entries()].find(([, items]) => items.length >= 5 && new Set(items.map((item) => item.user)).size >= 4);
    return match ? events.filter((event) => event.fields.sourceIp === match[0]).map((event) => event.id) : [];
  }
  if (ruleId === "AMN-RAN-301") {
    const massChange = events.find((event) => event.action === "mass_file_change" && Number(event.fields.fileCount ?? 0) >= 100);
    const tamper = events.some((event) => event.action === "security_tamper" || event.action === "backup_tamper");
    return massChange && tamper ? events.filter((event) => event.host === massChange.host).map((event) => event.id) : [];
  }
  if (ruleId === "AMN-CLD-401") {
    const impossible = events.find((event) => event.action === "token_signin" && event.fields.geoVelocity === true);
    const followOn = events.some((event) => ["mailbox_rule_create", "bulk_download", "consent_attempt"].includes(event.action));
    return impossible && followOn ? events.filter((event) => event.user === impossible.user).map((event) => event.id) : [];
  }
  return [];
}

export function detectEvents(events: SocEvent[], enabledRuleIds = DETECTION_RULES.map((rule) => rule.id)): SocAlert[] {
  return DETECTION_RULES.filter((rule) => enabledRuleIds.includes(rule.id)).flatMap((rule) => {
    const eventIds = matchedEventIds(rule.id, events);
    if (!eventIds.length) return [];
    const evidence = events.find((event) => event.id === eventIds[0])!;
    const score = rule.severity === "critical" ? 95 : rule.severity === "high" ? 78 : rule.severity === "medium" ? 52 : 25;
    return [{ id: `alert-${rule.id}`, ruleId: rule.id, title: rule.title, description: rule.description, severity: rule.severity, score, technique: rule.technique, host: evidence.host, user: evidence.user, eventIds, status: "new" as const, playbookId: rule.playbookId }];
  });
}

const QUERY_ALIASES: Record<string, keyof SocEvent | "field"> = {
  source: "source", category: "category", severity: "severity", action: "action", technique: "technique",
  host: "host", "host.name": "host", user: "user", "user.name": "user", ip: "field", process: "field",
};

export function queryEvents(events: SocEvent[], query: string): SocEvent[] {
  const terms = query.trim().split(/\s+/).filter((term) => term && term.toUpperCase() !== "AND");
  if (!terms.length) return events;
  return events.filter((event) => terms.every((term) => {
    const separator = term.indexOf(":");
    if (separator > 0) {
      const key = term.slice(0, separator).toLowerCase();
      const value = term.slice(separator + 1).replace(/^['"]|['"]$/g, "").toLowerCase();
      const property = QUERY_ALIASES[key];
      if (property === "field") return Object.values(event.fields).some((field) => String(field).toLowerCase().includes(value));
      if (property) return String(event[property]).toLowerCase().includes(value);
    }
    const haystack = `${event.source} ${event.category} ${event.action} ${event.host} ${event.user} ${event.summary} ${event.detail} ${event.technique} ${Object.values(event.fields).join(" ")}`.toLowerCase();
    return haystack.includes(term.toLowerCase());
  }));
}

function settleAutomaticSteps(run: PlaybookRun): PlaybookRun {
  const steps = run.steps.map((step) => ({ ...step }));
  const audit = [...run.audit];
  for (const step of steps) {
    if (step.status !== "pending") continue;
    if (step.mode === "approval") {
      step.status = "awaiting";
      audit.push(`بانتظار موافقة: ${step.title}`);
      return { ...run, steps, audit, status: "running" };
    }
    step.status = "done";
    audit.push(`تنفيذ آلي محاكى: ${step.title}`);
  }
  audit.push("اكتمل Playbook داخل بيئة المحاكاة");
  return { ...run, steps, audit, status: "completed" };
}

export function createPlaybookRun(alert: SocAlert): PlaybookRun {
  const definition = PLAYBOOKS[alert.playbookId];
  if (!definition) throw new Error("لا يوجد Playbook مرتبط بهذا التنبيه");
  return settleAutomaticSteps({
    id: `run-${alert.id}`,
    alertId: alert.id,
    playbookId: alert.playbookId,
    title: definition.title,
    status: "running",
    steps: definition.steps.map((step) => ({ ...step, status: "pending" })),
    audit: [`بدء Playbook للتنبيه ${alert.id}`],
  });
}

export function resolvePlaybookApproval(run: PlaybookRun, approved: boolean): PlaybookRun {
  const waitingIndex = run.steps.findIndex((step) => step.status === "awaiting");
  if (waitingIndex < 0 || run.status === "completed") return run;
  const steps = run.steps.map((step) => ({ ...step }));
  const waiting = steps[waitingIndex];
  waiting.status = approved ? "done" : "skipped";
  const audit = [...run.audit, `${approved ? "وافق المحلل على" : "رفض المحلل"}: ${waiting.title}`];
  return settleAutomaticSteps({ ...run, steps, audit });
}
