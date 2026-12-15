export type ProgramPillarId = "grc" | "cyber" | "physical" | "people" | "operations" | "soc" | "continuity";
export type ProgramControlStatus = "not-started" | "planned" | "in-progress" | "implemented" | "review";
export type ProgramFramework = "NCA ECC" | "ISO 27001" | "NIST CSF" | "PCI DSS";
export type EnterpriseDomainId = "zero-trust" | "autonomous" | "offensive" | "cloud-supply-chain" | "resilience-culture";
export type EnterpriseCapabilityStatus = "assessment" | "planned" | "integrating" | "operational";

export type ProgramPillar = {
  id: ProgramPillarId;
  number: number;
  title: string;
  shortTitle: string;
  description: string;
  color: string;
};

export type ProgramControl = {
  id: string;
  pillarId: ProgramPillarId;
  title: string;
  description: string;
  frameworks: ProgramFramework[];
  status: ProgramControlStatus;
  owner: string;
  dueDate: string;
  evidence: string;
};

export type ProgramRisk = {
  id: string;
  asset: string;
  threat: string;
  likelihood: number;
  impact: number;
  mitigation: string;
  owner: string;
  status: "open" | "treating" | "accepted" | "closed";
};

export type ProgramVulnerability = {
  id: string;
  asset: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  source: string;
  dueDate: string;
  owner: string;
  status: "open" | "fixing" | "accepted" | "fixed";
};

export type ProgramIncident = {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  detectedAt: string;
  owner: string;
  status: "open" | "containment" | "eradication" | "recovery" | "closed";
  action: string;
};

export type ProgramContinuityPlan = {
  id: string;
  service: string;
  owner: string;
  rtoHours: number;
  rpoHours: number;
  backup: string;
  lastExercise: string;
  status: "untested" | "scheduled" | "tested" | "review";
};

export type ProgramPolicy = {
  id: string;
  title: string;
  owner: string;
  reviewDate: string;
  status: "draft" | "approval" | "approved" | "review";
};

export type EnterpriseDomain = {
  id: EnterpriseDomainId;
  number: number;
  title: string;
  shortTitle: string;
  description: string;
  color: string;
};

export type EnterpriseCapability = {
  id: string;
  domainId: EnterpriseDomainId;
  abbreviation: string;
  title: string;
  description: string;
  outcome: string;
  references: string[];
  requiresExternalPlatform: boolean;
  status: EnterpriseCapabilityStatus;
  owner: string;
  dueDate: string;
  evidence: string;
};

export type SecurityProgramData = {
  schemaVersion: 1;
  organizationName: string;
  controls: ProgramControl[];
  risks: ProgramRisk[];
  vulnerabilities: ProgramVulnerability[];
  incidents: ProgramIncident[];
  continuity: ProgramContinuityPlan[];
  policies: ProgramPolicy[];
  advancedCapabilities: EnterpriseCapability[];
  createdAt: string;
  updatedAt: string;
};

type ProgramEnvelope = {
  product: "ameen-security-program";
  version: 1;
  algorithm: "AES-GCM-256";
  kdf: "PBKDF2-HMAC-SHA-256";
  iterations: number;
  salt: string;
  iv: string;
  ciphertext: string;
};

export const PROGRAM_PILLARS: ProgramPillar[] = [
  { id: "grc", number: 1, title: "الحوكمة وإدارة المخاطر والامتثال", shortTitle: "GRC", description: "السياسات وملكية المخاطر والامتثال والأدلة.", color: "#6d5bd0" },
  { id: "cyber", number: 2, title: "الأمن السيبراني والمعلوماتي", shortTitle: "Cyber & InfoSec", description: "الشبكات والنقاط الطرفية والهوية والتشفير.", color: "#168b82" },
  { id: "physical", number: 3, title: "الأمن الفيزيائي والمادي", shortTitle: "Physical", description: "الدخول والمراقبة والحريق والطاقة والبيئة.", color: "#b26d22" },
  { id: "people", number: 4, title: "أمن الأفراد والموارد البشرية", shortTitle: "Personnel", description: "الفحص والتوعية وإجراءات النقل والمغادرة.", color: "#aa4478" },
  { id: "operations", number: 5, title: "الأمن التشغيلي وإدارة الثغرات", shortTitle: "OPSEC & VM", description: "الفحص والتحديث والاختبار وإدارة التغيير.", color: "#2975a7" },
  { id: "soc", number: 6, title: "مراقبة الحوادث والاستجابة لها", shortTitle: "SOC & IR", description: "الرصد والتحليل والاحتواء والاستئصال والاستعادة.", color: "#c44949" },
  { id: "continuity", number: 7, title: "استمرارية الأعمال والتعافي", shortTitle: "BCP / DR", description: "النسخ الاحتياطي وRTO وRPO وتمارين الجاهزية.", color: "#3d8052" },
];

export const PROGRAM_FRAMEWORKS: ProgramFramework[] = ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"];

export const ENTERPRISE_DOMAINS: EnterpriseDomain[] = [
  { id: "zero-trust", number: 1, title: "معمارية انعدام الثقة", shortTitle: "Zero Trust", description: "قرار وصول لكل طلب وفق الهوية والجهاز والسياق وحساسية المورد.", color: "#6554c8" },
  { id: "autonomous", number: 2, title: "الدفاع الذكي والمؤتمت", shortTitle: "AI & Automation", description: "تحليلات سلوكية واستجابة منضبطة وحماية ذكية للبيانات.", color: "#168b82" },
  { id: "offensive", number: 3, title: "التحقق الهجومي المستمر", shortTitle: "Offensive", description: "محاكاة آمنة وقياس مستمر لسطح الهجوم وفرضيات التهديد.", color: "#c44949" },
  { id: "cloud-supply-chain", number: 4, title: "السحابة وسلسلة التوريد", shortTitle: "Cloud & Supply Chain", description: "رؤية موحدة للموردين والسحابة ومكونات البرمجيات.", color: "#2975a7" },
  { id: "resilience-culture", number: 5, title: "المرونة والثقافة السيبرانية", shortTitle: "Resilience & Culture", description: "قرارات قيادة مدرّبة وسلوك بشري قابل للقياس ونقل مدروس للمخاطر.", color: "#b26d22" },
];

type EnterpriseCapabilitySeed = Pick<EnterpriseCapability, "id" | "domainId" | "abbreviation" | "title" | "description" | "outcome" | "references" | "requiresExternalPlatform">;

const ENTERPRISE_CAPABILITY_SEEDS: EnterpriseCapabilitySeed[] = [
  { id: "zta-continuous", domainId: "zero-trust", abbreviation: "CV", title: "التحقق المستمر والسياقي", description: "إعادة تقييم الهوية وحالة الجهاز والموقع والتوقيت ومخاطر الجلسة عند كل طلب مهم.", outcome: "قرار وصول ديناميكي بأقل صلاحية بدل الثقة الدائمة بعد تسجيل الدخول.", references: ["NIST SP 800-207", "CISA ZTMM 2.0"], requiresExternalPlatform: true },
  { id: "zta-ztna", domainId: "zero-trust", abbreviation: "ZTNA", title: "الوصول للتطبيق دون شبكة موثوقة", description: "نشر التطبيقات للمستخدم المصرح فقط وإخفاء الشبكة الداخلية وتقليل الاعتماد على VPN واسع الصلاحيات.", outcome: "تقليل الحركة الجانبية ومساحة الوصول بعد اختراق حساب أو جهاز.", references: ["NIST SP 800-207", "CISA ZTMM 2.0"], requiresExternalPlatform: true },
  { id: "zta-microseg", domainId: "zero-trust", abbreviation: "Micro-Seg", title: "التجزئة الدقيقة", description: "عزل أحمال العمل والبيانات الحساسة بسياسات اتصال موثقة ومقيدة افتراضيًا.", outcome: "احتواء الاختراق داخل نطاق صغير مع مسارات اتصال قابلة للتدقيق.", references: ["NIST SP 800-207"], requiresExternalPlatform: true },

  { id: "auto-ueba", domainId: "autonomous", abbreviation: "UEBA", title: "التحليل السلوكي للهوية والكيانات", description: "بناء خط أساس للسلوك واكتشاف الانحرافات مع تفسير الإشارات ومراجعة التحيز والدقة.", outcome: "كشف أسرع لاختراق الحسابات وإساءة استخدام الصلاحيات دون حكم آلي أعمى.", references: ["NIST CSF 2.0 — Detect", "NIST AI RMF"], requiresExternalPlatform: true },
  { id: "auto-soar", domainId: "autonomous", abbreviation: "SOAR", title: "مسارات استجابة مؤتمتة بحواجز أمان", description: "عزل جهاز أو تعطيل جلسة أو حظر مؤشر عبر Playbooks مجرّبة ومحدودة النطاق وقابلة للتراجع.", outcome: "خفض زمن الاحتواء مع موافقة بشرية للإجراءات عالية الأثر.", references: ["NIST CSF 2.0 — Respond"], requiresExternalPlatform: true },
  { id: "auto-dlp", domainId: "autonomous", abbreviation: "DLP", title: "منع تسرب البيانات حسب السياق", description: "تصنيف البيانات ومراقبة قنوات المشاركة وتطبيق سياسات متدرجة تراعي العمل المشروع والخصوصية.", outcome: "تقليل التسرب العرضي والمتعمد مع سجل قرار واضح.", references: ["NIST CSF 2.0 — Protect", "NCA ECC"], requiresExternalPlatform: true },

  { id: "off-bas", domainId: "offensive", abbreviation: "BAS", title: "محاكاة الاختراق والتعديات", description: "تشغيل سيناريوهات آمنة ومصرح بها للتحقق من قدرة الضوابط على المنع والكشف والاستجابة.", outcome: "قياس فعلي مستمر للضوابط بدل الاعتماد على وجود الأداة فقط.", references: ["NIST CSF 2.0 — Detect", "MITRE ATT&CK"], requiresExternalPlatform: true },
  { id: "off-easm", domainId: "offensive", abbreviation: "EASM", title: "إدارة سطح الهجوم الخارجي", description: "اكتشاف الأصول المكشوفة والنطاقات والخدمات والشهادات والإعدادات الخاطئة والتحقق من ملكيتها.", outcome: "تقليل الأصول المنسية المكشوفة للإنترنت وترتيب المعالجة حسب المخاطر.", references: ["NIST CSF 2.0 — Identify"], requiresExternalPlatform: true },
  { id: "off-hunting", domainId: "offensive", abbreviation: "Hunt", title: "تقصي التهديدات المبني على فرضيات", description: "اختبار فرضيات حول APTs وأساليب الخصوم باستخدام قياسات EDR والهوية والشبكة والسحابة.", outcome: "كشف تهديدات تجاوزت التنبيهات وتحويل النتائج إلى حالات كشف جديدة.", references: ["NIST CSF 2.0 — Detect", "MITRE ATT&CK"], requiresExternalPlatform: true },

  { id: "cloud-tprm", domainId: "cloud-supply-chain", abbreviation: "TPRM", title: "إدارة مخاطر الطرف الثالث", description: "تصنيف الموردين حسب الحساسية وقياس وصولهم والتزاماتهم والإخطار بالحوادث وخطة الخروج.", outcome: "قرار تعاقدي وأمني مبني على المخاطر طوال دورة حياة المورد.", references: ["NIST CSF 2.0 — Govern", "NCA ECC"], requiresExternalPlatform: false },
  { id: "cloud-cnapp", domainId: "cloud-supply-chain", abbreviation: "CNAPP", title: "إدارة وضع وحماية السحابة", description: "ربط CSPM وCWPP وCIEM لرؤية الإعدادات والأحمال والهويات السحابية في سياق واحد.", outcome: "اكتشاف إعدادات وصلاحيات خطرة قبل تحولها إلى مسار اختراق.", references: ["NIST SP 800-207A", "NIST CSF 2.0"], requiresExternalPlatform: true },
  { id: "cloud-sbom", domainId: "cloud-supply-chain", abbreviation: "SCA / SBOM", title: "أمن سلسلة توريد البرمجيات", description: "إنشاء SBOM وفحص المكونات والتبعيات والتوقيعات وربط الثغرات ببناء التطبيق وإصداره.", outcome: "معرفة مكونات البرنامج والاستجابة السريعة لثغرات سلسلة التوريد.", references: ["CISA SBOM", "NIST CSF 2.0 — Govern"], requiresExternalPlatform: true },

  { id: "culture-phishing", domainId: "resilience-culture", abbreviation: "Spear-Phish", title: "محاكاة تصيد موجهة وآمنة", description: "سيناريوهات متدرجة حسب الدور مع موافقات وخصوصية وتدريب فوري قائم على السلوك.", outcome: "تحسين الإبلاغ والتمييز دون تحويل البرنامج إلى مراقبة عقابية.", references: ["NIST CSF 2.0 — Protect", "NCA ECC"], requiresExternalPlatform: true },
  { id: "culture-tabletop", domainId: "resilience-culture", abbreviation: "TTX", title: "تمارين أزمات للقيادة العليا", description: "تمرين فدية أو تسرب يختبر القرارات القانونية والتشغيلية والإعلامية والاستعادة.", outcome: "قرارات أسرع ومسؤوليات واضحة وقائمة تحسينات قابلة للإغلاق.", references: ["NIST CSF 2.0 — Respond / Recover"], requiresExternalPlatform: false },
  { id: "culture-insurance", domainId: "resilience-culture", abbreviation: "Risk Transfer", title: "التأمين السيبراني ونقل المخاطر", description: "مراجعة التغطية والاستثناءات وحدود الحوادث ومتطلبات الإخطار وربطها بسجل المخاطر.", outcome: "نقل محسوب لجزء من الخسارة المتبقية دون اعتباره بديلًا للضوابط.", references: ["NIST CSF 2.0 — Govern"], requiresExternalPlatform: false },
];

type ControlSeed = Pick<ProgramControl, "id" | "pillarId" | "title" | "description" | "frameworks">;

const CONTROL_SEEDS: ControlSeed[] = [
  { id: "grc-aup", pillarId: "grc", title: "سياسة الاستخدام المقبول", description: "تحديد الاستخدام المسموح والمحظور للأصول والحسابات والإنترنت.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF"] },
  { id: "grc-access", pillarId: "grc", title: "سياسة التحكم بالوصول", description: "دورة حياة الحسابات وفصل المهام والمراجعة الدورية للصلاحيات.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "grc-classification", pillarId: "grc", title: "تصنيف البيانات والتعامل معها", description: "ربط كل مستوى تصنيف بمتطلبات الحفظ والمشاركة والإتلاف.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF"] },
  { id: "grc-assets", pillarId: "grc", title: "حصر الأصول وتحديد المالكين", description: "سجل محدث للأصول الحساسة وقيمتها واعتمادياتها ومالكيها.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "grc-risk", pillarId: "grc", title: "منهجية تقييم ومعالجة المخاطر", description: "تقييم الاحتمالية والأثر وخطط المعالجة وقبول المخاطر المتبقية.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF"] },
  { id: "grc-evidence", pillarId: "grc", title: "برنامج قياس الامتثال والأدلة", description: "رصد الفجوات والإجراءات التصحيحية وتجميع أدلة التنفيذ.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },

  { id: "cyber-ngfw", pillarId: "cyber", title: "جدران الحماية الحديثة NGFW", description: "سياسات موثقة ومراجعة دورية ومنع الاتصالات غير الضرورية.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "cyber-idps", pillarId: "cyber", title: "أنظمة كشف ومنع الاختراق IDS/IPS", description: "ضبط التنبيهات وربطها بالمراقبة والاستجابة المركزية.", frameworks: ["NCA ECC", "NIST CSF", "PCI DSS"] },
  { id: "cyber-segmentation", pillarId: "cyber", title: "تجزئة الشبكة", description: "عزل الأنظمة الحساسة والإدارة والضيوف وتقليل الحركة الجانبية.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "cyber-edr", pillarId: "cyber", title: "حماية النقاط الطرفية EDR/XDR", description: "الوقاية والرصد والتحقيق والعزل وقياس تغطية الأجهزة.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF"] },
  { id: "cyber-disk", pillarId: "cyber", title: "تشفير الأقراص والأجهزة المحمولة", description: "تشفير كامل للأقراص وإدارة محكومة لمفاتيح الاسترداد.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "cyber-mfa", pillarId: "cyber", title: "التوثيق متعدد العوامل MFA", description: "فرض MFA للحسابات الحساسة والوصول البعيد والسحابة.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "cyber-least", pillarId: "cyber", title: "الحد الأدنى من الصلاحيات", description: "منح الوصول حسب الحاجة ومراجعته وإزالته عند انتهاء المبرر.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "cyber-pam", pillarId: "cyber", title: "إدارة الحسابات الممتازة PAM", description: "خزنة إدارية وتسجيل الجلسات وتدوير الأسرار وموافقات الوصول.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "cyber-crypto", pillarId: "cyber", title: "التشفير أثناء الحفظ والنقل", description: "تشفير قوي وإدارة مفاتيح وتدويرها ومنع البروتوكولات الضعيفة.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },

  { id: "physical-access", pillarId: "physical", title: "التحكم الفيزيائي بالدخول", description: "بطاقات أو وسائل موثوقة ومناطق أمنية وسجل زوار ومراجعة وصول.", frameworks: ["NCA ECC", "ISO 27001", "PCI DSS"] },
  { id: "physical-surveillance", pillarId: "physical", title: "CCTV وكشف التسلل", description: "تغطية المواقع الحرجة وحماية التسجيلات وخطة استجابة واضحة.", frameworks: ["NCA ECC", "ISO 27001", "PCI DSS"] },
  { id: "physical-environment", pillarId: "physical", title: "الحماية من الحريق والبيئة", description: "إطفاء مناسب وإنذار ومراقبة حرارة ورطوبة وصيانة موثقة.", frameworks: ["NCA ECC", "ISO 27001"] },
  { id: "physical-power", pillarId: "physical", title: "UPS والمولدات", description: "قدرة محسوبة واختبارات تحميل ومراقبة أعطال واستمرارية الوقود.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF"] },

  { id: "people-screening", pillarId: "people", title: "الفحص والتحري قبل التوظيف", description: "تحقق متناسب مع حساسية الدور ووفق أنظمة الخصوصية والعمل.", frameworks: ["NCA ECC", "ISO 27001"] },
  { id: "people-awareness", pillarId: "people", title: "برنامج التوعية والتدريب", description: "تدريب قابل للقياس ضد التصيد والهندسة الاجتماعية وتسرب البيانات.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "people-phishing", pillarId: "people", title: "محاكاة التصيد", description: "اختبارات آمنة وتدريب تصحيحي ومؤشرات تحسن دون عقوبات غير مناسبة.", frameworks: ["NCA ECC", "NIST CSF"] },
  { id: "people-offboarding", pillarId: "people", title: "إجراءات النقل والمغادرة", description: "سحب الصلاحيات والبطاقات والأجهزة والأسرار فورًا وحفظ الأدلة.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },

  { id: "ops-scan", pillarId: "operations", title: "الفحص الدوري للثغرات", description: "تغطية داخلية وخارجية والتحقق من النتائج ومتابعة الإغلاق.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "ops-patch", pillarId: "operations", title: "إدارة التحديثات الأمنية", description: "مدد معالجة حسب الخطورة واختبارات واستثناءات موثقة.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "ops-pentest", pillarId: "operations", title: "اختبار الاختراق والفريق الأحمر", description: "اختبارات مصرح بها وإعادة اختبار وخطة إغلاق للنتائج.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "ops-change", pillarId: "operations", title: "إدارة التغيير الآمن", description: "تقييم أمني وموافقة واختبار وخطة رجوع قبل التغييرات الجوهرية.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF"] },

  { id: "soc-monitoring", pillarId: "soc", title: "مراقبة أمنية مستمرة", description: "مناوبات وتصعيد وتغطية مناسبة للمخاطر وقياس زمن الاكتشاف.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "soc-siem", pillarId: "soc", title: "SIEM وإدارة السجلات", description: "مصادر حرجة ومزامنة وقت وحالات استخدام واحتفاظ محمي.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "soc-soar", pillarId: "soc", title: "أتمتة الاستجابة SOAR", description: "مسارات آمنة بموافقات وحدود وتوثيق لكل إجراء آلي.", frameworks: ["NCA ECC", "NIST CSF"] },
  { id: "soc-irp", pillarId: "soc", title: "خطة الاستجابة للحوادث IRP", description: "أدوار واتصالات وتصنيف واحتواء واستئصال واستعادة ودروس.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },

  { id: "bcp-backup", pillarId: "continuity", title: "قاعدة النسخ الاحتياطي 3-2-1", description: "ثلاث نسخ على وسيطين ونسخة منفصلة أو غير قابلة للتغيير ومشفرة.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
  { id: "bcp-objectives", pillarId: "continuity", title: "تحديد RTO وRPO", description: "أهداف معتمدة ناتجة عن تحليل أثر الأعمال ومتوافقة مع الاعتماديات.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF"] },
  { id: "bcp-drp", pillarId: "continuity", title: "خطة التعافي من الكوارث DRP", description: "خطوات وأدوار واتصالات وترتيب استعادة الأنظمة والمواقع البديلة.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF"] },
  { id: "bcp-exercises", pillarId: "continuity", title: "تمارين المحاكاة والاستعادة", description: "تمارين دورية وقياس النتائج وإجراءات تصحيحية وإعادة اختبار.", frameworks: ["NCA ECC", "ISO 27001", "NIST CSF", "PCI DSS"] },
];

const POLICY_TITLES = [
  "سياسة الاستخدام المقبول",
  "سياسة التحكم بالوصول وإدارة الهوية",
  "سياسة تصنيف وحماية البيانات",
  "منهجية إدارة المخاطر السيبرانية",
  "سياسة إدارة الثغرات والتحديثات",
  "سياسة إدارة التغيير",
  "خطة الاستجابة للحوادث",
  "سياسة استمرارية الأعمال والتعافي",
];

const STORAGE_KEY = "ameen.security-program.encrypted.v1";
const KDF_ITERATIONS = 600_000;
const AAD_TEXT = "AMEEN_SECURITY_PROGRAM_V1";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const value = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(value);
  return value;
}

function bytesToBase64(value: ArrayBuffer | Uint8Array): string {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  let binary = "";
  for (let index = 0; index < bytes.length; index += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
  }
  return btoa(binary);
}

function base64ToBuffer(value: string): ArrayBuffer {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes.buffer;
}

function textToBuffer(value: string): ArrayBuffer {
  const bytes = encoder.encode(value);
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

async function deriveProgramKey(password: string, salt: ArrayBuffer, iterations: number) {
  const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function isEnvelope(value: unknown): value is ProgramEnvelope {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<ProgramEnvelope>;
  return candidate.product === "ameen-security-program" && candidate.version === 1 && candidate.algorithm === "AES-GCM-256" &&
    candidate.kdf === "PBKDF2-HMAC-SHA-256" && typeof candidate.iterations === "number" && candidate.iterations >= 100_000 &&
    candidate.iterations <= 2_000_000 && typeof candidate.salt === "string" && typeof candidate.iv === "string" && typeof candidate.ciphertext === "string";
}

function readEnvelope(): ProgramEnvelope | null {
  const raw = localStorage.getItem(STORAGE_KEY);
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    return isEnvelope(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

async function encryptProgram(data: SecurityProgramData, key: CryptoKey, salt: ArrayBuffer, iterations: number): Promise<ProgramEnvelope> {
  const iv = randomBytes(16);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, tagLength: 128, additionalData: textToBuffer(AAD_TEXT) },
    key,
    textToBuffer(JSON.stringify(data)),
  );
  return {
    product: "ameen-security-program",
    version: 1,
    algorithm: "AES-GCM-256",
    kdf: "PBKDF2-HMAC-SHA-256",
    iterations,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ciphertext),
  };
}

async function decryptProgram(envelope: ProgramEnvelope, key: CryptoKey): Promise<SecurityProgramData> {
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBuffer(envelope.iv), tagLength: 128, additionalData: textToBuffer(AAD_TEXT) },
    key,
    base64ToBuffer(envelope.ciphertext),
  );
  const parsed = JSON.parse(decoder.decode(plaintext)) as Partial<SecurityProgramData>;
  if (parsed.schemaVersion !== 1 || !Array.isArray(parsed.controls) || !Array.isArray(parsed.risks) || !Array.isArray(parsed.incidents)) {
    throw new Error("ملف البرنامج الأمني غير صالح");
  }
  return normalizeSecurityProgramData(parsed);
}

function createDefaultAdvancedCapabilities(): EnterpriseCapability[] {
  return ENTERPRISE_CAPABILITY_SEEDS.map((capability) => ({
    ...capability,
    status: "assessment",
    owner: "",
    dueDate: "",
    evidence: "",
  }));
}

export function createDefaultSecurityProgram(): SecurityProgramData {
  const now = new Date().toISOString();
  return {
    schemaVersion: 1,
    organizationName: "منظمتي",
    controls: CONTROL_SEEDS.map((control) => ({ ...control, status: "not-started", owner: "", dueDate: "", evidence: "" })),
    risks: [],
    vulnerabilities: [],
    incidents: [],
    continuity: [],
    policies: POLICY_TITLES.map((title, index) => ({ id: `policy-${index + 1}`, title, owner: "", reviewDate: "", status: "draft" })),
    advancedCapabilities: createDefaultAdvancedCapabilities(),
    createdAt: now,
    updatedAt: now,
  };
}

export function normalizeSecurityProgramData(parsed: Partial<SecurityProgramData>): SecurityProgramData {
  const defaults = createDefaultSecurityProgram();
  const currentCapabilities = new Map(
    (Array.isArray(parsed.advancedCapabilities) ? parsed.advancedCapabilities : []).map((capability) => [capability.id, capability]),
  );
  return {
    schemaVersion: 1,
    organizationName: typeof parsed.organizationName === "string" ? parsed.organizationName : defaults.organizationName,
    controls: Array.isArray(parsed.controls) ? parsed.controls : defaults.controls,
    risks: Array.isArray(parsed.risks) ? parsed.risks : [],
    vulnerabilities: Array.isArray(parsed.vulnerabilities) ? parsed.vulnerabilities : [],
    incidents: Array.isArray(parsed.incidents) ? parsed.incidents : [],
    continuity: Array.isArray(parsed.continuity) ? parsed.continuity : [],
    policies: Array.isArray(parsed.policies) ? parsed.policies : defaults.policies,
    advancedCapabilities: createDefaultAdvancedCapabilities().map((capability) => ({
      ...capability,
      ...(currentCapabilities.get(capability.id) ?? {}),
      id: capability.id,
      domainId: capability.domainId,
      abbreviation: capability.abbreviation,
      title: capability.title,
      description: capability.description,
      outcome: capability.outcome,
      references: capability.references,
      requiresExternalPlatform: capability.requiresExternalPlatform,
    })),
    createdAt: typeof parsed.createdAt === "string" ? parsed.createdAt : defaults.createdAt,
    updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : defaults.updatedAt,
  };
}

export function securityProgramExists() {
  return typeof window !== "undefined" && Boolean(readEnvelope());
}

export async function unlockOrCreateSecurityProgram(password: string): Promise<{ key: CryptoKey; data: SecurityProgramData; created: boolean }> {
  if (!crypto.subtle) throw new Error("افتح أمين عبر اتصال HTTPS لاستخدام التشفير");
  const current = readEnvelope();
  if (!current) {
    if (password.length < 14) throw new Error("استخدم عبارة مرور من 14 حرفًا على الأقل");
    const salt = randomBytes(16);
    const key = await deriveProgramKey(password, salt.buffer, KDF_ITERATIONS);
    const data = createDefaultSecurityProgram();
    localStorage.setItem(STORAGE_KEY, JSON.stringify(await encryptProgram(data, key, salt.buffer, KDF_ITERATIONS)));
    return { key, data, created: true };
  }
  const key = await deriveProgramKey(password, base64ToBuffer(current.salt), current.iterations);
  try {
    return { key, data: await decryptProgram(current, key), created: false };
  } catch {
    throw new Error("عبارة المرور غير صحيحة أو أن السجل تالف");
  }
}

export async function saveSecurityProgram(key: CryptoKey, data: SecurityProgramData) {
  const current = readEnvelope();
  if (!current) throw new Error("تعذر العثور على مساحة البرنامج الأمني");
  const next = { ...data, updatedAt: new Date().toISOString() };
  localStorage.setItem(STORAGE_KEY, JSON.stringify(await encryptProgram(next, key, base64ToBuffer(current.salt), current.iterations)));
  return next;
}

export function exportSecurityProgramBackup() {
  const raw = localStorage.getItem(STORAGE_KEY);
  if (!raw) throw new Error("لا توجد بيانات لتصديرها");
  return new Blob([raw], { type: "application/json" });
}

export function importSecurityProgramBackup(raw: string) {
  const parsed: unknown = JSON.parse(raw);
  if (!isEnvelope(parsed)) throw new Error("هذا الملف ليس نسخة مشفرة صالحة من برنامج أمين الأمني");
  localStorage.setItem(STORAGE_KEY, JSON.stringify(parsed));
}

export function removeSecurityProgram() {
  localStorage.removeItem(STORAGE_KEY);
}

export function createProgramId(prefix: string) {
  return `${prefix}-${crypto.randomUUID()}`;
}

export function controlMaturity(status: ProgramControlStatus) {
  return ({ "not-started": 0, planned: 20, "in-progress": 55, implemented: 100, review: 70 } as const)[status];
}

export function programMaturity(data: SecurityProgramData) {
  if (!data.controls.length) return 0;
  return Math.round(data.controls.reduce((total, control) => total + controlMaturity(control.status), 0) / data.controls.length);
}

export function enterpriseCapabilityMaturity(status: EnterpriseCapabilityStatus) {
  return ({ assessment: 0, planned: 25, integrating: 65, operational: 100 } as const)[status];
}

export function enterpriseMaturity(data: SecurityProgramData) {
  if (!data.advancedCapabilities.length) return 0;
  return Math.round(data.advancedCapabilities.reduce((total, capability) => total + enterpriseCapabilityMaturity(capability.status), 0) / data.advancedCapabilities.length);
}

export function riskScore(risk: Pick<ProgramRisk, "likelihood" | "impact">) {
  return Math.max(1, Math.min(5, risk.likelihood)) * Math.max(1, Math.min(5, risk.impact));
}
