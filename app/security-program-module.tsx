"use client";

import {
  Activity,
  AlertTriangle,
  Bot,
  Building2,
  ChevronLeft,
  ClipboardCheck,
  CloudCog,
  DatabaseBackup,
  Download,
  FileCheck2,
  FileWarning,
  Fingerprint,
  Gauge,
  HardDrive,
  KeyRound,
  Laptop,
  ListChecks,
  LockKeyhole,
  Network,
  Plus,
  Radar,
  Router,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Sparkles,
  Trash2,
  Upload,
  UsersRound,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
  ENTERPRISE_DOMAINS,
  PROGRAM_FRAMEWORKS,
  PROGRAM_PILLARS,
  controlMaturity,
  createProgramId,
  enterpriseCapabilityMaturity,
  enterpriseMaturity,
  exportSecurityProgramBackup,
  importSecurityProgramBackup,
  programMaturity,
  removeSecurityProgram,
  riskScore,
  saveSecurityProgram,
  securityProgramExists,
  unlockOrCreateSecurityProgram,
  type ProgramContinuityPlan,
  type ProgramControlStatus,
  type EnterpriseCapabilityStatus,
  type EnterpriseDomainId,
  type ProgramIncident,
  type ProgramPillarId,
  type ProgramPolicy,
  type ProgramRisk,
  type ProgramVulnerability,
  type SecurityProgramData,
} from "./security-program";

type ProgramTab = "overview" | "controls" | "risks" | "vulnerabilities" | "incidents" | "continuity" | "enterprise" | "innovation";

const CONTROL_STATUS: { value: ProgramControlStatus; label: string }[] = [
  { value: "not-started", label: "غير مبدوء" },
  { value: "planned", label: "مخطط" },
  { value: "in-progress", label: "قيد التنفيذ" },
  { value: "implemented", label: "مطبق" },
  { value: "review", label: "يحتاج مراجعة" },
];

const ENTERPRISE_STATUS: { value: EnterpriseCapabilityStatus; label: string; hint: string }[] = [
  { value: "assessment", label: "قيد التقييم", hint: "نطاق وبيانات وأصحاب مصلحة غير مكتملة" },
  { value: "planned", label: "مخطط", hint: "خطة ومالك وموعد مستهدف" },
  { value: "integrating", label: "قيد التكامل", hint: "تنفيذ أو تجربة محدودة مع قياس" },
  { value: "operational", label: "تشغيلي ومقاس", hint: "يعمل فعليًا وله دليل ومؤشرات" },
];

const tabs: { id: ProgramTab; label: string; icon: typeof ShieldCheck }[] = [
  { id: "overview", label: "نظرة تنفيذية", icon: Gauge },
  { id: "controls", label: "الضوابط", icon: ListChecks },
  { id: "risks", label: "المخاطر", icon: AlertTriangle },
  { id: "vulnerabilities", label: "الثغرات", icon: ScanSearch },
  { id: "incidents", label: "الحوادث", icon: Siren },
  { id: "continuity", label: "الاستمرارية", icon: DatabaseBackup },
  { id: "enterprise", label: "Zero Trust المتقدم", icon: Fingerprint },
  { id: "innovation", label: "مختبر الابتكار", icon: Sparkles },
];

const enterpriseComparison = [
  { criterion: "النهج", traditional: "ثقة ضمنية ومحيط شبكي", advanced: "افتراض الاختراق والتحقق لكل طلب" },
  { criterion: "الاستجابة", traditional: "يدوية بعد التنبيه", advanced: "Playbooks منضبطة وسريعة وقابلة للتراجع" },
  { criterion: "التقييم", traditional: "فحص أو اختبار سنوي", advanced: "تحقق مستمر عبر BAS وEASM والتقصي" },
  { criterion: "محور الحماية", traditional: "الأجهزة والشبكة", advanced: "الهوية والجهاز والتطبيق والبيانات والسحابة" },
];

const enterpriseRoadmap = [
  { phase: "0–90 يومًا", title: "تأسيس الرؤية والهوية", items: "حصر الموارد وتدفقات البيانات، MFA مقاوم للتصيد، حالة الجهاز، سجل الموردين، وخط أساس للسجلات." },
  { phase: "3–6 أشهر", title: "وصول مقيد وتجارب محكومة", items: "ZTNA لتطبيق حساس، تجزئة دقيقة، تصنيف DLP، SOAR بموافقة بشرية، وSBOM داخل CI/CD." },
  { phase: "6–12 شهرًا", title: "كشف وتحقق مستمران", items: "UEBA، EASM، BAS آمن، Threat Hunting، وCNAPP مع مؤشرات تغطية وجودة واضحة." },
  { phase: "مستمر", title: "تحسين ومرونة مؤسسية", items: "قياس القرار، تمارين قيادة، اختبارات استعادة، مراجعة الموردين والتأمين، وإغلاق الدروس." },
];

const riskStatusLabel: Record<ProgramRisk["status"], string> = { open: "مفتوح", treating: "تحت المعالجة", accepted: "مقبول", closed: "مغلق" };
const findingStatusLabel: Record<ProgramVulnerability["status"], string> = { open: "مفتوحة", fixing: "قيد المعالجة", accepted: "مقبولة", fixed: "تم الإصلاح" };
const incidentStatusLabel: Record<ProgramIncident["status"], string> = { open: "مفتوحة", containment: "احتواء", eradication: "استئصال", recovery: "استعادة", closed: "مغلقة" };
const planStatusLabel: Record<ProgramContinuityPlan["status"], string> = { untested: "غير مختبرة", scheduled: "مجدولة", tested: "مختبرة", review: "تحتاج تحديث" };
const policyStatusLabel: Record<ProgramPolicy["status"], string> = { draft: "مسودة", approval: "قيد الاعتماد", approved: "معتمدة", review: "تحتاج مراجعة" };
const severityLabel = { critical: "حرجة", high: "عالية", medium: "متوسطة", low: "منخفضة" } as const;

function download(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function today() {
  return new Date().toISOString().slice(0, 10);
}

function maturityLabel(value: number) {
  if (value >= 81) return "محسّن";
  if (value >= 61) return "متقدم";
  if (value >= 41) return "مُدار";
  if (value >= 21) return "أساسي";
  return "ابتدائي";
}

function riskLevel(score: number) {
  if (score >= 20) return { label: "حرج", className: "critical" };
  if (score >= 12) return { label: "عالٍ", className: "high" };
  if (score >= 6) return { label: "متوسط", className: "medium" };
  return { label: "منخفض", className: "low" };
}

export default function SecurityProgramModule({ notify }: { notify: (message: string) => void }) {
  const [exists, setExists] = useState(false);
  const [key, setKey] = useState<CryptoKey | null>(null);
  const [data, setData] = useState<SecurityProgramData | null>(null);
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [saveState, setSaveState] = useState<"saved" | "saving" | "error">("saved");
  const [tab, setTab] = useState<ProgramTab>("overview");
  const [pillarFilter, setPillarFilter] = useState<ProgramPillarId | "all">("all");
  const [statusFilter, setStatusFilter] = useState<ProgramControlStatus | "all">("all");
  const [enterpriseDomain, setEnterpriseDomain] = useState<EnterpriseDomainId | "all">("all");
  const backupInput = useRef<HTMLInputElement>(null);
  const saveQueue = useRef<Promise<void>>(Promise.resolve());

  const [riskForm, setRiskForm] = useState({ asset: "", threat: "", likelihood: 3, impact: 3, mitigation: "", owner: "" });
  const [findingForm, setFindingForm] = useState({ asset: "", title: "", severity: "high" as ProgramVulnerability["severity"], source: "فحص دوري", dueDate: "", owner: "" });
  const [incidentForm, setIncidentForm] = useState({ title: "", severity: "medium" as ProgramIncident["severity"], owner: "", action: "" });
  const [planForm, setPlanForm] = useState({ service: "", owner: "", rtoHours: 4, rpoHours: 1, backup: "3-2-1 مشفر" });

  useEffect(() => {
    const timer = window.setTimeout(() => setExists(securityProgramExists()), 0);
    return () => window.clearTimeout(timer);
  }, []);

  useEffect(() => {
    if (!key) return;
    let timer = window.setTimeout(() => undefined, 0);
    const lock = () => {
      setKey(null);
      setData(null);
      setPassword("");
      notify("قُفل مركز البرنامج الأمني بعد 10 دقائق من عدم النشاط");
    };
    const reset = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(lock, 10 * 60 * 1000);
    };
    reset();
    window.addEventListener("pointerdown", reset);
    window.addEventListener("keydown", reset);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("pointerdown", reset);
      window.removeEventListener("keydown", reset);
    };
  }, [key, notify]);

  const queueSave = (next: SecurityProgramData) => {
    if (!key) return;
    setSaveState("saving");
    saveQueue.current = saveQueue.current
      .then(async () => { await saveSecurityProgram(key, next); })
      .then(() => setSaveState("saved"))
      .catch(() => setSaveState("error"));
  };

  const commit = (updater: (current: SecurityProgramData) => SecurityProgramData) => {
    if (!data) return;
    const next = { ...updater(data), updatedAt: new Date().toISOString() };
    setData(next);
    queueSave(next);
  };

  const handleUnlock = async () => {
    setError("");
    if (!exists && password !== confirmation) { setError("عبارتا المرور غير متطابقتين"); return; }
    setBusy(true);
    try {
      const result = await unlockOrCreateSecurityProgram(password);
      setExists(true);
      setKey(result.key);
      setData(result.data);
      setPassword("");
      setConfirmation("");
      notify(result.created ? "أُنشئ مركز البرنامج الأمني المشفر" : "فُتح مركز البرنامج الأمني بأمان");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "تعذر فتح البرنامج الأمني");
    } finally { setBusy(false); }
  };

  const importBackup = async (file?: File) => {
    if (!file) return;
    try {
      importSecurityProgramBackup(await file.text());
      setExists(true);
      setKey(null);
      setData(null);
      notify("تم استيراد النسخة المشفرة؛ افتحها بعبارة المرور الأصلية");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "تعذر استيراد النسخة");
    }
  };

  if (!key || !data) {
    return (
      <div className="module-view program-view">
        <section className="program-locked-hero">
          <div className="program-lock-mark"><Building2 size={34} /></div>
          <div className="program-lock-copy">
            <span>برنامج مؤسسي محلي التشفير</span>
            <h2>{exists ? "افتح مركز البرنامج الأمني" : "أنشئ مركز البرنامج الأمني"}</h2>
            <p>سجلات الضوابط والمخاطر والثغرات والحوادث وخطط التعافي تُشفّر داخل جهازك ولا تُرفع إلى خادم أمين.</p>
          </div>
          <div className="program-crypto-badge"><LockKeyhole size={17} /> AES-GCM 256</div>
        </section>

        <section className="program-unlock-grid">
          <div className="program-auth-card">
            <label><span>عبارة مرور البرنامج</span><input type="password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder={exists ? "أدخل العبارة" : "14 حرفًا على الأقل"} onKeyDown={(event) => event.key === "Enter" && void handleUnlock()} /></label>
            {!exists && <label><span>تأكيد العبارة</span><input type="password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} placeholder="أعد كتابة العبارة" onKeyDown={(event) => event.key === "Enter" && void handleUnlock()} /></label>}
            {error && <div className="inline-error"><AlertTriangle size={16} />{error}</div>}
            <button className="primary-button program-unlock-button" onClick={() => void handleUnlock()} disabled={busy || !password}>{busy ? "جارٍ اشتقاق المفتاح…" : exists ? "فتح المركز" : "إنشاء المركز المشفر"} <ChevronLeft size={17} /></button>
            <input ref={backupInput} hidden type="file" accept=".ameen-program,.json,application/json" onChange={(event) => void importBackup(event.target.files?.[0])} />
            <button className="text-action" onClick={() => backupInput.current?.click()}><Upload size={15} /> استيراد نسخة مشفرة</button>
          </div>
          <div className="program-assurance-card">
            <h3>حماية مستقلة للسجل المؤسسي</h3>
            <div><Fingerprint size={18} /><span><strong>PBKDF2-SHA-256</strong><small>600,000 دورة مع ملح عشوائي</small></span></div>
            <div><ShieldCheck size={18} /><span><strong>AES-GCM 256</strong><small>IV فريد 128 بت ووسم سلامة 128 بت</small></span></div>
            <div><HardDrive size={18} /><span><strong>Local-first</strong><small>البيانات المشفرة تبقى في المتصفح</small></span></div>
            <p><AlertTriangle size={14} /> نسيان العبارة يعني تعذر الاستعادة. احتفظ بنسخة مشفرة في مكان آمن.</p>
          </div>
        </section>
      </div>
    );
  }

  const maturity = programMaturity(data);
  const advancedMaturity = enterpriseMaturity(data);
  const openRisks = data.risks.filter((risk) => risk.status !== "closed");
  const urgentRisks = openRisks.filter((risk) => riskScore(risk) >= 12).length;
  const openFindings = data.vulnerabilities.filter((finding) => finding.status !== "fixed").length;
  const activeIncidents = data.incidents.filter((incident) => incident.status !== "closed").length;
  const testedPlans = data.continuity.filter((plan) => plan.status === "tested").length;
  const visibleControls = data.controls.filter((control) => (pillarFilter === "all" || control.pillarId === pillarFilter) && (statusFilter === "all" || control.status === statusFilter));
  const visibleCapabilities = data.advancedCapabilities.filter((capability) => enterpriseDomain === "all" || capability.domainId === enterpriseDomain);
  const operationalCapabilities = data.advancedCapabilities.filter((capability) => capability.status === "operational").length;
  const integratingCapabilities = data.advancedCapabilities.filter((capability) => capability.status === "integrating").length;
  const externalCapabilities = data.advancedCapabilities.filter((capability) => capability.requiresExternalPlatform).length;

  const frameworkStats = PROGRAM_FRAMEWORKS.map((framework) => {
    const controls = data.controls.filter((control) => control.frameworks.includes(framework));
    const score = controls.length ? Math.round(controls.reduce((total, control) => total + controlMaturity(control.status), 0) / controls.length) : 0;
    return { framework, count: controls.length, score };
  });

  const patchControl = (id: string, patch: Partial<SecurityProgramData["controls"][number]>) => commit((current) => ({ ...current, controls: current.controls.map((control) => control.id === id ? { ...control, ...patch } : control) }));
  const patchPolicy = (id: string, patch: Partial<ProgramPolicy>) => commit((current) => ({ ...current, policies: current.policies.map((policy) => policy.id === id ? { ...policy, ...patch } : policy) }));
  const patchCapability = (id: string, patch: Partial<SecurityProgramData["advancedCapabilities"][number]>) => commit((current) => ({ ...current, advancedCapabilities: current.advancedCapabilities.map((capability) => capability.id === id ? { ...capability, ...patch } : capability) }));

  const addRisk = () => {
    if (!riskForm.asset.trim() || !riskForm.threat.trim()) { notify("أضف الأصل والتهديد قبل الحفظ"); return; }
    const risk: ProgramRisk = { id: createProgramId("risk"), ...riskForm, status: "open" };
    commit((current) => ({ ...current, risks: [risk, ...current.risks] }));
    setRiskForm({ asset: "", threat: "", likelihood: 3, impact: 3, mitigation: "", owner: "" });
    notify("أُضيف الخطر إلى السجل المشفر");
  };

  const addFinding = () => {
    if (!findingForm.asset.trim() || !findingForm.title.trim()) { notify("أضف الأصل ووصف الثغرة"); return; }
    const finding: ProgramVulnerability = { id: createProgramId("finding"), ...findingForm, status: "open" };
    commit((current) => ({ ...current, vulnerabilities: [finding, ...current.vulnerabilities] }));
    setFindingForm({ asset: "", title: "", severity: "high", source: "فحص دوري", dueDate: "", owner: "" });
    notify("أُضيفت الثغرة إلى سجل المعالجة");
  };

  const addIncident = () => {
    if (!incidentForm.title.trim()) { notify("أضف وصف الحادث"); return; }
    const incident: ProgramIncident = { id: createProgramId("incident"), ...incidentForm, detectedAt: new Date().toISOString(), status: "open" };
    commit((current) => ({ ...current, incidents: [incident, ...current.incidents] }));
    setIncidentForm({ title: "", severity: "medium", owner: "", action: "" });
    notify("فُتحت حالة حادث جديدة");
  };

  const addPlan = () => {
    if (!planForm.service.trim()) { notify("أضف اسم الخدمة الحرجة"); return; }
    const plan: ProgramContinuityPlan = { id: createProgramId("plan"), ...planForm, lastExercise: "", status: "untested" };
    commit((current) => ({ ...current, continuity: [plan, ...current.continuity] }));
    setPlanForm({ service: "", owner: "", rtoHours: 4, rpoHours: 1, backup: "3-2-1 مشفر" });
    notify("أُضيفت خدمة إلى خطة الاستمرارية");
  };

  const removeRecord = (register: "risks" | "vulnerabilities" | "incidents" | "continuity", id: string) => {
    if (!window.confirm("هل تريد حذف هذا السجل نهائيًا؟")) return;
    commit((current) => ({ ...current, [register]: current[register].filter((record) => record.id !== id) }));
  };

  return (
    <div className="module-view program-view">
      <section className="program-main-header">
        <div className="program-title-icon"><Building2 size={28} /></div>
        <div className="program-title-copy"><span>من الحوكمة إلى التعافي</span><h2>مركز البرنامج الأمني المؤسسي</h2><p>حوّل الركائز السبع إلى ضوابط قابلة للقياس وسجلات تنفيذية مشفرة بدل قوائم نظرية.</p></div>
        <div className="program-header-actions">
          <span className={"program-save-state " + saveState}>{saveState === "saving" ? "جارٍ التشفير…" : saveState === "error" ? "تعذر الحفظ" : "محفوظ مشفرًا"}</span>
          <button title="تصدير نسخة مشفرة" onClick={() => { download(exportSecurityProgramBackup(), `ameen-security-program-${today()}.ameen-program`); notify("نُزّلت نسخة البرنامج المشفرة"); }}><Download size={17} /></button>
          <button title="قفل المركز" onClick={() => { setKey(null); setData(null); }}><LockKeyhole size={17} /></button>
        </div>
      </section>

      <section className="program-context-bar">
        <label><span>اسم الجهة</span><input value={data.organizationName} onChange={(event) => setData({ ...data, organizationName: event.target.value })} onBlur={() => queueSave({ ...data, updatedAt: new Date().toISOString() })} /></label>
        <div><Fingerprint size={15} /> تشفير محلي مستقل</div>
        <div><Activity size={15} /> آخر تحديث {new Intl.DateTimeFormat("ar-SA", { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" }).format(new Date(data.updatedAt))}</div>
      </section>

      <nav className="program-tabs" aria-label="أقسام البرنامج الأمني">
        {tabs.map((item) => {
          const Icon = item.icon;
          return <button key={item.id} className={tab === item.id ? "active" : ""} onClick={() => setTab(item.id)}><Icon size={17} />{item.label}</button>;
        })}
      </nav>

      {tab === "overview" && (
        <>
          <section className="program-metrics">
            <article className="maturity-card"><div className="maturity-dial" style={{ "--maturity": `${maturity * 3.6}deg` } as React.CSSProperties}><span><strong>{maturity}%</strong><small>{maturityLabel(maturity)}</small></span></div><div><span>النضج العام</span><h3>{maturityLabel(maturity)}</h3><p>محسوب من حالة {data.controls.length} ضابطًا موزعة على سبع ركائز.</p></div></article>
            <article><span className="program-metric-icon risk"><AlertTriangle size={21} /></span><div><strong>{openRisks.length}</strong><span>مخاطر مفتوحة</span><small>{urgentRisks} عالية أو حرجة</small></div></article>
            <article><span className="program-metric-icon finding"><FileWarning size={21} /></span><div><strong>{openFindings}</strong><span>ثغرات قيد المعالجة</span><small>{data.vulnerabilities.length - openFindings} مغلقة</small></div></article>
            <article><span className="program-metric-icon incident"><Siren size={21} /></span><div><strong>{activeIncidents}</strong><span>حوادث نشطة</span><small>{data.incidents.length - activeIncidents} مغلقة</small></div></article>
            <article><span className="program-metric-icon recovery"><DatabaseBackup size={21} /></span><div><strong>{testedPlans}/{data.continuity.length}</strong><span>خطط استعادة مختبرة</span><small>اختبار فعلي مطلوب</small></div></article>
          </section>

          <section className="program-section">
            <div className="section-heading"><div><span>الركائز السبع</span><h3>تغطية البرنامج الأمني</h3></div><span className="count-pill">{data.controls.filter((control) => control.status === "implemented").length} مطبق</span></div>
            <div className="pillar-grid">
              {PROGRAM_PILLARS.map((pillar) => {
                const controls = data.controls.filter((control) => control.pillarId === pillar.id);
                const score = controls.length ? Math.round(controls.reduce((total, control) => total + controlMaturity(control.status), 0) / controls.length) : 0;
                return (
                  <button key={pillar.id} className="pillar-card" onClick={() => { setPillarFilter(pillar.id); setTab("controls"); }} style={{ "--pillar-color": pillar.color } as React.CSSProperties}>
                    <span className="pillar-number">{pillar.number}</span><div><small>{pillar.shortTitle}</small><strong>{pillar.title}</strong><p>{pillar.description}</p></div>
                    <div className="pillar-progress"><span><i style={{ width: `${score}%` }} /></span><b>{score}%</b></div>
                  </button>
                );
              })}
            </div>
          </section>

          <section className="program-double-grid">
            <div className="program-section framework-panel">
              <div className="section-heading"><div><span>مصفوفة استرشادية</span><h3>جاهزية أطر الامتثال</h3></div><ClipboardCheck size={19} /></div>
              {frameworkStats.map((item) => <div className="framework-row" key={item.framework}><span><strong>{item.framework}</strong><small>{item.count} ضابطًا مرتبطًا</small></span><div><i style={{ width: `${item.score}%` }} /></div><b>{item.score}%</b></div>)}
              <p className="program-disclaimer"><AlertTriangle size={14} /> النسبة مؤشر داخلي وليست شهادة اعتماد أو نتيجة تدقيق رسمي.</p>
            </div>
            <div className="program-section policy-panel">
              <div className="section-heading"><div><span>السياسات والإجراءات</span><h3>سجل الاعتماد والمراجعة</h3></div><FileCheck2 size={19} /></div>
              <div className="policy-list">{data.policies.map((policy) => <div key={policy.id}><span><strong>{policy.title}</strong><input aria-label={`مالك ${policy.title}`} placeholder="المالك" value={policy.owner} onChange={(event) => patchPolicy(policy.id, { owner: event.target.value })} /></span><select value={policy.status} onChange={(event) => patchPolicy(policy.id, { status: event.target.value as ProgramPolicy["status"] })}>{Object.entries(policyStatusLabel).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select><input aria-label={`مراجعة ${policy.title}`} type="date" value={policy.reviewDate} onChange={(event) => patchPolicy(policy.id, { reviewDate: event.target.value })} /></div>)}</div>
            </div>
          </section>
        </>
      )}

      {tab === "controls" && (
        <section className="program-section">
          <div className="section-heading"><div><span>مسؤولية • موعد • دليل</span><h3>كتالوج الضوابط التنفيذي</h3></div><span className="count-pill">{visibleControls.length}</span></div>
          <div className="program-filters">
            <label><span>الركيزة</span><select value={pillarFilter} onChange={(event) => setPillarFilter(event.target.value as ProgramPillarId | "all")}><option value="all">جميع الركائز</option>{PROGRAM_PILLARS.map((pillar) => <option key={pillar.id} value={pillar.id}>{pillar.number}. {pillar.title}</option>)}</select></label>
            <label><span>الحالة</span><select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value as ProgramControlStatus | "all")}><option value="all">جميع الحالات</option>{CONTROL_STATUS.map((status) => <option key={status.value} value={status.value}>{status.label}</option>)}</select></label>
          </div>
          <div className="program-control-list">{visibleControls.map((control) => {
            const pillar = PROGRAM_PILLARS.find((item) => item.id === control.pillarId)!;
            return <article key={control.id} style={{ "--pillar-color": pillar.color } as React.CSSProperties}><div className="control-program-head"><span>{pillar.number}. {pillar.shortTitle}</span><select className={control.status} value={control.status} onChange={(event) => patchControl(control.id, { status: event.target.value as ProgramControlStatus })}>{CONTROL_STATUS.map((status) => <option key={status.value} value={status.value}>{status.label}</option>)}</select></div><h4>{control.title}</h4><p>{control.description}</p><div className="framework-tags">{control.frameworks.map((framework) => <span key={framework}>{framework}</span>)}</div><div className="control-program-fields"><label><span>المالك</span><input placeholder="اسم الفريق أو المسؤول" value={control.owner} onChange={(event) => patchControl(control.id, { owner: event.target.value })} /></label><label><span>الموعد المستهدف</span><input type="date" value={control.dueDate} onChange={(event) => patchControl(control.id, { dueDate: event.target.value })} /></label><label className="evidence-field"><span>الدليل أو الملاحظة</span><input placeholder="رابط داخلي، رقم مستند، أو وصف الدليل" value={control.evidence} onChange={(event) => patchControl(control.id, { evidence: event.target.value })} /></label></div></article>;
          })}</div>
        </section>
      )}

      {tab === "risks" && (
        <section className="program-section register-section">
          <div className="section-heading"><div><span>الاحتمالية × الأثر</span><h3>سجل المخاطر وخطط المعالجة</h3></div><AlertTriangle size={19} /></div>
          <div className="register-form risk-form">
            <label><span>الأصل الحساس</span><input value={riskForm.asset} onChange={(event) => setRiskForm({ ...riskForm, asset: event.target.value })} placeholder="مثال: نظام الموارد البشرية" /></label>
            <label><span>التهديد أو السيناريو</span><input value={riskForm.threat} onChange={(event) => setRiskForm({ ...riskForm, threat: event.target.value })} placeholder="وصول غير مصرح" /></label>
            <label><span>الاحتمالية (1-5)</span><input type="number" min="1" max="5" value={riskForm.likelihood} onChange={(event) => setRiskForm({ ...riskForm, likelihood: Number(event.target.value) })} /></label>
            <label><span>الأثر (1-5)</span><input type="number" min="1" max="5" value={riskForm.impact} onChange={(event) => setRiskForm({ ...riskForm, impact: Number(event.target.value) })} /></label>
            <label><span>خطة التخفيف</span><input value={riskForm.mitigation} onChange={(event) => setRiskForm({ ...riskForm, mitigation: event.target.value })} placeholder="MFA ومراجعة الصلاحيات" /></label>
            <label><span>المالك</span><input value={riskForm.owner} onChange={(event) => setRiskForm({ ...riskForm, owner: event.target.value })} placeholder="مسؤول الخطر" /></label>
            <button onClick={addRisk}><Plus size={17} /> إضافة الخطر</button>
          </div>
          <div className="register-list">{!data.risks.length && <div className="register-empty"><ShieldCheck size={26} /><strong>سجل المخاطر جاهز</strong><p>أضف أول أصل وسيناريو تهديد لتحديد الأولوية وخطة المعالجة.</p></div>}{data.risks.map((risk) => { const score = riskScore(risk); const level = riskLevel(score); return <article key={risk.id}><span className={`risk-score ${level.className}`}><strong>{score}</strong><small>{level.label}</small></span><div className="register-copy"><small>{risk.asset}</small><h4>{risk.threat}</h4><p>{risk.mitigation || "لم تُحدد خطة معالجة بعد"}</p><span>{risk.owner || "دون مالك"}</span></div><select value={risk.status} onChange={(event) => commit((current) => ({ ...current, risks: current.risks.map((item) => item.id === risk.id ? { ...item, status: event.target.value as ProgramRisk["status"] } : item) }))}>{Object.entries(riskStatusLabel).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select><button className="danger-icon" onClick={() => removeRecord("risks", risk.id)} aria-label="حذف الخطر"><Trash2 size={16} /></button></article>; })}</div>
        </section>
      )}

      {tab === "vulnerabilities" && (
        <section className="program-section register-section">
          <div className="section-heading"><div><span>اكتشاف • أولوية • معالجة</span><h3>إدارة الثغرات والتحديثات</h3></div><ScanSearch size={19} /></div>
          <div className="register-form">
            <label><span>الأصل</span><input value={findingForm.asset} onChange={(event) => setFindingForm({ ...findingForm, asset: event.target.value })} placeholder="خادم أو تطبيق" /></label>
            <label><span>الثغرة</span><input value={findingForm.title} onChange={(event) => setFindingForm({ ...findingForm, title: event.target.value })} placeholder="وصف مختصر" /></label>
            <label><span>الخطورة</span><select value={findingForm.severity} onChange={(event) => setFindingForm({ ...findingForm, severity: event.target.value as ProgramVulnerability["severity"] })}>{Object.entries(severityLabel).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
            <label><span>المصدر</span><input value={findingForm.source} onChange={(event) => setFindingForm({ ...findingForm, source: event.target.value })} /></label>
            <label><span>تاريخ المعالجة</span><input type="date" value={findingForm.dueDate} onChange={(event) => setFindingForm({ ...findingForm, dueDate: event.target.value })} /></label>
            <label><span>المالك</span><input value={findingForm.owner} onChange={(event) => setFindingForm({ ...findingForm, owner: event.target.value })} /></label>
            <button onClick={addFinding}><Plus size={17} /> إضافة الثغرة</button>
          </div>
          <div className="register-list">{!data.vulnerabilities.length && <div className="register-empty"><FileCheck2 size={26} /><strong>لا توجد نتائج مسجلة</strong><p>استورد نتائج أدوات الفحص يدويًا أو سجل النتائج المهمة هنا.</p></div>}{data.vulnerabilities.map((finding) => <article key={finding.id}><span className={`severity-chip ${finding.severity}`}>{severityLabel[finding.severity]}</span><div className="register-copy"><small>{finding.asset} • {finding.source}</small><h4>{finding.title}</h4><p>{finding.dueDate ? `المعالجة قبل ${finding.dueDate}` : "لم يحدد موعد للمعالجة"}</p><span>{finding.owner || "دون مالك"}</span></div><select value={finding.status} onChange={(event) => commit((current) => ({ ...current, vulnerabilities: current.vulnerabilities.map((item) => item.id === finding.id ? { ...item, status: event.target.value as ProgramVulnerability["status"] } : item) }))}>{Object.entries(findingStatusLabel).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select><button className="danger-icon" onClick={() => removeRecord("vulnerabilities", finding.id)} aria-label="حذف الثغرة"><Trash2 size={16} /></button></article>)}</div>
        </section>
      )}

      {tab === "incidents" && (
        <section className="program-section register-section">
          <div className="section-heading"><div><span>كشف • احتواء • استئصال • استعادة</span><h3>مركز الحوادث والاستجابة</h3></div><Siren size={19} /></div>
          <div className="ir-lifecycle"><span>1. الكشف</span><i /><span>2. الاحتواء</span><i /><span>3. الاستئصال</span><i /><span>4. الاستعادة</span><i /><span>5. الدروس</span></div>
          <div className="register-form incident-form">
            <label><span>وصف الحادث</span><input value={incidentForm.title} onChange={(event) => setIncidentForm({ ...incidentForm, title: event.target.value })} placeholder="تنبيه أو نشاط مشبوه" /></label>
            <label><span>الخطورة</span><select value={incidentForm.severity} onChange={(event) => setIncidentForm({ ...incidentForm, severity: event.target.value as ProgramIncident["severity"] })}>{Object.entries(severityLabel).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
            <label><span>قائد الاستجابة</span><input value={incidentForm.owner} onChange={(event) => setIncidentForm({ ...incidentForm, owner: event.target.value })} /></label>
            <label><span>الإجراء الأول</span><input value={incidentForm.action} onChange={(event) => setIncidentForm({ ...incidentForm, action: event.target.value })} placeholder="عزل الأصل وجمع الأدلة" /></label>
            <button onClick={addIncident}><Plus size={17} /> فتح حادث</button>
          </div>
          <div className="register-list">{!data.incidents.length && <div className="register-empty"><Radar size={26} /><strong>لا توجد حوادث مسجلة</strong><p>السجل جاهز لتوثيق الاكتشاف والتصعيد والاستجابة والدروس.</p></div>}{data.incidents.map((incident) => <article key={incident.id}><span className={`severity-chip ${incident.severity}`}>{severityLabel[incident.severity]}</span><div className="register-copy"><small>{new Intl.DateTimeFormat("ar-SA", { dateStyle: "medium", timeStyle: "short" }).format(new Date(incident.detectedAt))}</small><h4>{incident.title}</h4><p>{incident.action || "لم يوثق الإجراء الأول"}</p><span>{incident.owner || "دون قائد استجابة"}</span></div><select value={incident.status} onChange={(event) => commit((current) => ({ ...current, incidents: current.incidents.map((item) => item.id === incident.id ? { ...item, status: event.target.value as ProgramIncident["status"] } : item) }))}>{Object.entries(incidentStatusLabel).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select><button className="danger-icon" onClick={() => removeRecord("incidents", incident.id)} aria-label="حذف الحادث"><Trash2 size={16} /></button></article>)}</div>
        </section>
      )}

      {tab === "continuity" && (
        <section className="program-section register-section">
          <div className="section-heading"><div><span>3-2-1 • RTO • RPO • اختبار</span><h3>استمرارية الأعمال والتعافي</h3></div><DatabaseBackup size={19} /></div>
          <div className="continuity-explainer"><article><strong>RTO</strong><span>أقصى زمن مقبول لإعادة الخدمة</span></article><article><strong>RPO</strong><span>أقصى فترة بيانات يمكن فقدها</span></article><article><strong>3-2-1</strong><span>3 نسخ، وسيطان، ونسخة منفصلة</span></article></div>
          <div className="register-form continuity-form">
            <label><span>الخدمة الحرجة</span><input value={planForm.service} onChange={(event) => setPlanForm({ ...planForm, service: event.target.value })} placeholder="خدمة العملاء" /></label>
            <label><span>المالك</span><input value={planForm.owner} onChange={(event) => setPlanForm({ ...planForm, owner: event.target.value })} /></label>
            <label><span>RTO بالساعات</span><input type="number" min="0" value={planForm.rtoHours} onChange={(event) => setPlanForm({ ...planForm, rtoHours: Number(event.target.value) })} /></label>
            <label><span>RPO بالساعات</span><input type="number" min="0" value={planForm.rpoHours} onChange={(event) => setPlanForm({ ...planForm, rpoHours: Number(event.target.value) })} /></label>
            <label><span>استراتيجية النسخ</span><input value={planForm.backup} onChange={(event) => setPlanForm({ ...planForm, backup: event.target.value })} /></label>
            <button onClick={addPlan}><Plus size={17} /> إضافة الخطة</button>
          </div>
          <div className="continuity-list">{!data.continuity.length && <div className="register-empty"><DatabaseBackup size={26} /><strong>ابدأ بالخدمات الأهم</strong><p>حدد أهداف التعافي ثم اختبر الاستعادة فعليًا ووثق النتيجة.</p></div>}{data.continuity.map((plan) => <article key={plan.id}><div className="continuity-title"><span><DatabaseBackup size={18} /></span><div><strong>{plan.service}</strong><small>{plan.owner || "دون مالك"}</small></div></div><div className="objective-pills"><span><b>{plan.rtoHours}</b> ساعة RTO</span><span><b>{plan.rpoHours}</b> ساعة RPO</span></div><p>{plan.backup}</p><label><span>آخر تمرين</span><input type="date" value={plan.lastExercise} onChange={(event) => commit((current) => ({ ...current, continuity: current.continuity.map((item) => item.id === plan.id ? { ...item, lastExercise: event.target.value } : item) }))} /></label><select value={plan.status} onChange={(event) => commit((current) => ({ ...current, continuity: current.continuity.map((item) => item.id === plan.id ? { ...item, status: event.target.value as ProgramContinuityPlan["status"] } : item) }))}>{Object.entries(planStatusLabel).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select><button className="danger-icon" onClick={() => removeRecord("continuity", plan.id)} aria-label="حذف الخطة"><Trash2 size={16} /></button></article>)}</div>
        </section>
      )}

      {tab === "enterprise" && (
        <>
          <section className="enterprise-hero">
            <div className="enterprise-hero-copy">
              <span><Fingerprint size={17} /> Enterprise Grade • Zero Trust</span>
              <h3>افترض الاختراق، تحقّق دائمًا، واستجب بذكاء</h3>
              <p>طبقة انتقال عملية من الدفاع المحيطي إلى قرارات وصول لكل طلب، قياس سلوكي، تحقق هجومي مستمر، وحوكمة للسحابة وسلسلة التوريد.</p>
              <div className="enterprise-principles"><b>لا ثقة ضمنية</b><b>أقل صلاحية</b><b>قياس مستمر</b><b>أتمتة منضبطة</b></div>
            </div>
            <div className="enterprise-score-card">
              <div className="maturity-dial enterprise-dial" style={{ "--maturity": `${advancedMaturity * 3.6}deg` } as React.CSSProperties}><span><strong>{advancedMaturity}%</strong><small>نضج متقدم</small></span></div>
              <div><strong>{operationalCapabilities}/{data.advancedCapabilities.length}</strong><span>قدرات تشغيلية ومقاسة</span></div>
            </div>
          </section>

          <section className="enterprise-kpis">
            <article><Gauge size={20} /><div><strong>{advancedMaturity}%</strong><span>نضج القدرات المتقدمة</span></div></article>
            <article><Activity size={20} /><div><strong>{integratingCapabilities}</strong><span>قدرات قيد التكامل</span></div></article>
            <article><CloudCog size={20} /><div><strong>{externalCapabilities}</strong><span>تحتاج منصة أو موصلًا خارجيًا</span></div></article>
            <article><ShieldCheck size={20} /><div><strong>{data.advancedCapabilities.length}</strong><span>قدرة قابلة للتخطيط والقياس</span></div></article>
          </section>

          <section className="innovation-boundary enterprise-boundary">
            <ShieldAlert size={22} /><div><strong>لوحة قيادة وليست محرك ZTNA أو SOAR بحد ذاته</strong><p>يسجل أمين الحالة والمالك والموعد والدليل داخل الحاوية المشفرة. التشغيل الحقيقي للعزل، UEBA، BAS، CNAPP أو فحص السحابة يتطلب منصات مؤسسية وهوية وأجهزة قياس وموصلات خلفية مصرحًا بها. لا تغيّر الحالة إلى «تشغيلي ومقاس» قبل اختبار القدرة وإرفاق دليل.</p></div>
          </section>

          <section className="program-section">
            <div className="section-heading"><div><span>خمسة مجالات استراتيجية</span><h3>خريطة التحول المؤسسي</h3></div><span className="count-pill">15 قدرة</span></div>
            <div className="enterprise-domain-grid">
              {ENTERPRISE_DOMAINS.map((domain) => {
                const capabilities = data.advancedCapabilities.filter((capability) => capability.domainId === domain.id);
                const score = capabilities.length ? Math.round(capabilities.reduce((total, capability) => total + enterpriseCapabilityMaturity(capability.status), 0) / capabilities.length) : 0;
                return <button key={domain.id} className={enterpriseDomain === domain.id ? "active" : ""} style={{ "--domain-color": domain.color } as React.CSSProperties} onClick={() => setEnterpriseDomain(enterpriseDomain === domain.id ? "all" : domain.id)}><span>{domain.number}</span><small>{domain.shortTitle}</small><strong>{domain.title}</strong><p>{domain.description}</p><div><i style={{ width: `${score}%` }} /><b>{score}%</b></div></button>;
              })}
            </div>
          </section>

          <section className="program-section enterprise-catalog">
            <div className="section-heading"><div><span>حالة • مالك • موعد • دليل</span><h3>سجل القدرات المتقدمة</h3></div><button className="enterprise-clear-filter" onClick={() => setEnterpriseDomain("all")}>{enterpriseDomain === "all" ? "كل المجالات" : "إظهار الكل"}</button></div>
            <div className="enterprise-capability-grid">
              {visibleCapabilities.map((capability) => {
                const domain = ENTERPRISE_DOMAINS.find((item) => item.id === capability.domainId)!;
                const status = ENTERPRISE_STATUS.find((item) => item.value === capability.status)!;
                return (
                  <article key={capability.id} style={{ "--domain-color": domain.color } as React.CSSProperties}>
                    <div className="enterprise-capability-head"><span><b>{capability.abbreviation}</b>{domain.shortTitle}</span>{capability.requiresExternalPlatform && <small><CloudCog size={12} /> يتطلب منصة خارجية</small>}</div>
                    <h4>{capability.title}</h4>
                    <p>{capability.description}</p>
                    <div className="enterprise-outcome"><ShieldCheck size={14} /><span>{capability.outcome}</span></div>
                    <div className="framework-tags">{capability.references.map((reference) => <span key={reference}>{reference}</span>)}</div>
                    <label className="enterprise-status-field"><span>حالة التنفيذ</span><select className={`enterprise-status ${capability.status}`} value={capability.status} onChange={(event) => patchCapability(capability.id, { status: event.target.value as EnterpriseCapabilityStatus })}>{ENTERPRISE_STATUS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}</select><small>{status.hint}</small></label>
                    <div className="enterprise-fields">
                      <label><span>المالك</span><input aria-label={`مالك ${capability.title}`} placeholder="الفريق المسؤول" value={capability.owner} onChange={(event) => patchCapability(capability.id, { owner: event.target.value })} /></label>
                      <label><span>الموعد المستهدف</span><input aria-label={`موعد ${capability.title}`} type="date" value={capability.dueDate} onChange={(event) => patchCapability(capability.id, { dueDate: event.target.value })} /></label>
                      <label className="enterprise-evidence"><span>الدليل أو التكامل</span><input aria-label={`دليل ${capability.title}`} placeholder="رقم تجربة، لوحة قياس، أو رابط داخلي" value={capability.evidence} onChange={(event) => patchCapability(capability.id, { evidence: event.target.value })} /></label>
                    </div>
                  </article>
                );
              })}
            </div>
          </section>

          <section className="program-double-grid enterprise-analysis-grid">
            <div className="program-section enterprise-comparison">
              <div className="section-heading"><div><span>الفارق التشغيلي</span><h3>من التقليدي إلى المتطور</h3></div><Network size={19} /></div>
              <div className="enterprise-table-wrap"><table><thead><tr><th>المعيار</th><th>تقليدي</th><th>Enterprise Grade</th></tr></thead><tbody>{enterpriseComparison.map((row) => <tr key={row.criterion}><th>{row.criterion}</th><td>{row.traditional}</td><td>{row.advanced}</td></tr>)}</tbody></table></div>
            </div>
            <div className="program-section automation-guardrails">
              <div className="section-heading"><div><span>أتمتة مسؤولة</span><h3>حواجز أمان SOAR والذكاء الاصطناعي</h3></div><Bot size={19} /></div>
              <div><span>1</span><p><strong>نطاق محدود</strong> ابدأ بالمراقبة ثم إجراءات قابلة للتراجع على أصول تجريبية.</p></div>
              <div><span>2</span><p><strong>موافقة بشرية</strong> لتعطيل الحسابات الحرجة أو الحذف أو الإجراءات واسعة الأثر.</p></div>
              <div><span>3</span><p><strong>سجل وتفسير</strong> احتفظ بسبب القرار والمدخلات والنتيجة ووقت التراجع.</p></div>
              <div><span>4</span><p><strong>اختبار وفشل آمن</strong> اختبر Playbook دوريًا وأوقفه تلقائيًا عند تجاوز حد الضرر.</p></div>
            </div>
          </section>

          <section className="program-section enterprise-roadmap">
            <div className="section-heading"><div><span>تنفيذ تدريجي قائم على المخاطر</span><h3>خارطة طريق مقترحة لمدة 12 شهرًا</h3></div><Radar size={19} /></div>
            <div>{enterpriseRoadmap.map((phase, index) => <article key={phase.phase}><span>{index + 1}</span><small>{phase.phase}</small><strong>{phase.title}</strong><p>{phase.items}</p></article>)}</div>
          </section>

          <section className="enterprise-sources">
            <span>مرجع التصميم الاسترشادي:</span>
            <a href="https://csrc.nist.gov/pubs/sp/800/207/final" target="_blank" rel="noreferrer">NIST SP 800-207</a>
            <a href="https://www.cisa.gov/zero-trust-maturity-model" target="_blank" rel="noreferrer">CISA ZTMM 2.0</a>
            <a href="https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final" target="_blank" rel="noreferrer">NIST CSF 2.0</a>
            <a href="https://www.cisa.gov/topics/information-communications-technology-supply-chain-security/sbom" target="_blank" rel="noreferrer">CISA SBOM</a>
          </section>
        </>
      )}

      {tab === "innovation" && (
        <>
          <section className="innovation-hero">
            <div><span><Sparkles size={17} /> تصميم بديل واقعي</span><h3>أمين ليس موقعًا فقط — بل منظومة محلية أولًا</h3><p>المتصفح لا يملك صلاحية فحص الجهاز كاملًا أو تشغيل EDR. الحل المبتكر هو فصل الوظائف إلى بوابة عامة، ووكيل محلي، وإضافة متصفح، ومزامنة مشفرة اختيارية.</p></div>
            <ShieldCheck size={48} />
          </section>

          <section className="architecture-flow">
            <article><span><Laptop size={24} /></span><strong>بوابة أمين</strong><p>لوحات ووعي وفحوص يختارها المستخدم.</p><small className="ready">متاح الآن</small></article><i><ChevronLeft size={20} /></i>
            <article><span><Bot size={24} /></span><strong>Ameen Agent</strong><p>فحص ملفات الجهاز عبر YARA ومحرك موثوق وبإذن صريح.</p><small>مسار تطوير</small></article><i><ChevronLeft size={20} /></i>
            <article><span><Router size={24} /></span><strong>إضافة المتصفح</strong><p>فحص الرابط والمرسل قبل فتح الصفحة.</p><small>مسار تطوير</small></article><i><ChevronLeft size={20} /></i>
            <article><span><CloudCog size={24} /></span><strong>مزامنة صفرية المعرفة</strong><p>الخادم يرى نصًا مشفرًا فقط ومفاتيح المستخدم لا تغادر جهازه.</p><small>اختياري</small></article>
          </section>

          <section className="innovation-grid">
            <article><span><Bot size={22} /></span><div><small>Endpoint</small><h4>وكيل فحص محلي متعدد الأنظمة</h4><p>يفحص الملفات والعمليات ومؤشرات الاختراق بإذن المستخدم، ويرسل ملخصًا منزوع البيانات إلى اللوحة.</p><b>يحل فجوة فحص الجهاز</b></div></article>
            <article><span><KeyRound size={22} /></span><div><small>Identity</small><h4>Passkeys وموافقة من جهاز موثوق</h4><p>تقليل الاعتماد على كلمات المرور وربط الإجراءات الحساسة بتأكيد مستقل.</p><b>مقاومة أعلى للتصيد</b></div></article>
            <article><span><Network size={22} /></span><div><small>SOC</small><h4>موصلات SIEM/SOAR دون نسخ البيانات</h4><p>إرسال أحداث معيارية وموقعة بدل رفع الملفات أو أسرار المستخدم إلى لوحة عامة.</p><b>تكامل مؤسسي آمن</b></div></article>
            <article><span><UsersRound size={22} /></span><div><small>Awareness</small><h4>محاكي حوادث وتمارين Tabletop</h4><p>سيناريوهات متفرعة تقيس قرارات الفرق وتصدر قائمة إجراءات تصحيحية.</p><b>تعلم قابل للقياس</b></div></article>
            <article><span><DatabaseBackup size={22} /></span><div><small>Resilience</small><h4>اختبار استعادة دون كشف النسخة</h4><p>يتحقق محليًا من سلامة النسخ وإمكانية فكها ويُسجل إثبات الاختبار فقط.</p><b>قياس حقيقي للتوافر</b></div></article>
            <article><span><Radar size={22} /></span><div><small>Threat intelligence</small><h4>سمعة متعددة المصادر مع شرح القرار</h4><p>تجمع عدة إشارات مستقلة وتعرض سبب الخطر، مع تجنب الحكم القطعي على الرسائل.</p><b>شفافية بدل صندوق أسود</b></div></article>
          </section>

          <section className="innovation-boundary">
            <ShieldAlert size={22} /><div><strong>حدود النسخة العامة</strong><p>استخدم الموقع العام للتجربة والتوعية والسجلات الوهمية فقط. البيانات المؤسسية شديدة الحساسية تحتاج استضافة مخصصة، مراجعة خصوصية، صلاحيات مؤسسية، وسجلات تدقيق مستقلة قبل الاستخدام الإنتاجي.</p></div>
          </section>
        </>
      )}

      <section className="program-footer-actions">
        <div><LockKeyhole size={16} /><span><strong>كل السجلات داخل حاوية مشفرة</strong><small>المفتاح يبقى في الذاكرة ويُمسح عند القفل</small></span></div>
        <button onClick={() => { if (!window.confirm("سيُحذف مركز البرنامج الأمني المشفر من هذا المتصفح نهائيًا. هل أنت متأكد؟")) return; removeSecurityProgram(); setKey(null); setData(null); setExists(false); notify("حُذف مركز البرنامج الأمني من هذا الجهاز"); }}><Trash2 size={15} /> حذف مساحة البرنامج</button>
      </section>
    </div>
  );
}
