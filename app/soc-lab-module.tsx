"use client";

import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronLeft,
  CircleHelp,
  FileCheck2,
  Fingerprint,
  Gauge,
  Laptop,
  ListChecks,
  LockKeyhole,
  Network,
  Play,
  Radar,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Siren,
  UsersRound,
  WifiOff,
} from "lucide-react";
import { useMemo, useState } from "react";
import {
  DETECTION_RULES,
  SOC_SCENARIOS,
  createPlaybookRun,
  detectEvents,
  getLabEndpoints,
  getScenarioEvents,
  queryEvents,
  resolvePlaybookApproval,
  type EndpointStatus,
  type PlaybookRun,
  type SocAlert,
  type SocAlertStatus,
  type SocScenarioId,
  type SocSeverity,
} from "./soc-lab";

type LabTab = "edr" | "siem" | "soar" | "learn";

const tabItems: { id: LabTab; label: string; icon: typeof ShieldCheck }[] = [
  { id: "edr", label: "EDR والنقاط الطرفية", icon: Laptop },
  { id: "siem", label: "SIEM والتحقيق", icon: Radar },
  { id: "soar", label: "SOAR والاستجابة", icon: Bot },
  { id: "learn", label: "شرح وتمارين", icon: FileCheck2 },
];

const severityLabel: Record<SocSeverity, string> = { critical: "حرج", high: "عالٍ", medium: "متوسط", low: "منخفض" };
const alertStatusLabel: Record<SocAlertStatus, string> = { new: "جديد", investigating: "قيد التحقيق", benign: "سليم/إيجابي كاذب", incident: "حادث مؤكد" };
const endpointStatusLabel: Record<EndpointStatus, string> = { healthy: "سليم", "at-risk": "معرّض للخطر", isolated: "معزول — محاكاة" };
const stepStatusLabel = { pending: "معلّق", awaiting: "بانتظار موافقة", done: "تم", skipped: "تم التجاوز" } as const;
const sourceLabel = { EDR: "EDR", Identity: "الهوية", Network: "الشبكة", Email: "البريد", Cloud: "السحابة" } as const;

function statusTone(status: EndpointStatus) {
  return status === "isolated" ? "isolated" : status === "at-risk" ? "risk" : "healthy";
}

export default function SocLabModule({ notify }: { notify: (message: string) => void }) {
  const [scenarioId, setScenarioId] = useState<SocScenarioId>("suspicious-script");
  const [tab, setTab] = useState<LabTab>("edr");
  const [events, setEvents] = useState(getScenarioEvents("suspicious-script"));
  const [endpoints, setEndpoints] = useState(getLabEndpoints("suspicious-script"));
  const [enabledRules, setEnabledRules] = useState(DETECTION_RULES.map((rule) => rule.id));
  const [alerts, setAlerts] = useState<SocAlert[]>(detectEvents(getScenarioEvents("suspicious-script")));
  const [selectedAlertId, setSelectedAlertId] = useState("alert-AMN-EDR-101");
  const [query, setQuery] = useState("");
  const [run, setRun] = useState<PlaybookRun | null>(null);
  const [progress, setProgress] = useState({ scenario: false, query: false, triage: false, playbook: false });

  const scenario = SOC_SCENARIOS.find((item) => item.id === scenarioId)!;
  const selectedAlert = alerts.find((alert) => alert.id === selectedAlertId) ?? alerts[0] ?? null;
  const visibleEvents = useMemo(() => queryEvents(events, query), [events, query]);
  const processEvents = events.filter((event) => event.category === "process" || event.category === "file");
  const lessonScore = Object.values(progress).filter(Boolean).length * 25;

  const loadScenario = (id = scenarioId) => {
    const nextEvents = getScenarioEvents(id);
    const nextAlerts = detectEvents(nextEvents, enabledRules);
    setEvents(nextEvents);
    setEndpoints(getLabEndpoints(id));
    setAlerts(nextAlerts);
    setSelectedAlertId(nextAlerts[0]?.id ?? "");
    setQuery("");
    setRun(null);
    setProgress((current) => ({ ...current, scenario: true }));
    setTab("edr");
    notify(`تم تحميل سيناريو ${SOC_SCENARIOS.find((item) => item.id === id)?.title} ببيانات تركيبية`);
  };

  const chooseScenario = (id: SocScenarioId) => {
    setScenarioId(id);
    loadScenario(id);
  };

  const toggleRule = (ruleId: string) => {
    const nextEnabled = enabledRules.includes(ruleId) ? enabledRules.filter((id) => id !== ruleId) : [...enabledRules, ruleId];
    const nextAlerts = detectEvents(events, nextEnabled);
    setEnabledRules(nextEnabled);
    setAlerts(nextAlerts);
    setSelectedAlertId(nextAlerts[0]?.id ?? "");
    setRun(null);
  };

  const patchEndpoint = (hostname: string, status: EndpointStatus) => {
    setEndpoints((current) => current.map((endpoint) => endpoint.hostname === hostname ? { ...endpoint, status, risk: status === "isolated" ? Math.max(endpoint.risk, 85) : status === "healthy" ? 8 : endpoint.risk } : endpoint));
  };

  const isolateEndpoint = (hostname: string) => {
    if (!window.confirm(`هذا عزل محاكى للجهاز ${hostname}. هل تريد متابعة التجربة؟`)) return;
    patchEndpoint(hostname, "isolated");
    notify(`عُزل ${hostname} داخل المحاكاة فقط`);
  };

  const patchAlert = (id: string, status: SocAlertStatus) => {
    setAlerts((current) => current.map((alert) => alert.id === id ? { ...alert, status } : alert));
    if (status === "investigating" || status === "incident" || status === "benign") setProgress((current) => ({ ...current, triage: true }));
  };

  const startPlaybook = () => {
    if (!selectedAlert) return;
    patchAlert(selectedAlert.id, "incident");
    const next = createPlaybookRun({ ...selectedAlert, status: "incident" });
    setRun(next);
    notify("بدأ Playbook ونفّذ خطوات الإثراء الآمنة ثم توقف عند الموافقة البشرية");
  };

  const decideApproval = (approved: boolean) => {
    if (!run) return;
    const waiting = run.steps.find((step) => step.status === "awaiting");
    const next = resolvePlaybookApproval(run, approved);
    setRun(next);
    if (approved && waiting?.action === "isolate" && selectedAlert?.host) patchEndpoint(selectedAlert.host, "isolated");
    if (next.status === "completed") setProgress((current) => ({ ...current, playbook: true }));
    notify(approved ? "سُجلت الموافقة ونُفذ الإجراء داخل المحاكاة" : "سُجل الرفض وتابع Playbook بخطواته الآمنة");
  };

  const applyQuery = (value: string) => {
    setQuery(value);
    if (value.trim()) setProgress((current) => ({ ...current, query: true }));
  };

  return (
    <div className="module-view soc-lab-view">
      <section className="soc-hero">
        <div className="soc-hero-icon"><Radar size={31} /></div>
        <div className="soc-hero-copy"><span>Blue Team Learning Lab</span><h2>مختبر EDR وSIEM وSOAR</h2><p>تعلّم كيف تتحول قياسات الجهاز والهوية إلى أحداث موحدة، ثم قاعدة كشف وتنبيه وتحقيق واستجابة منضبطة.</p></div>
        <div className="soc-hero-stats"><div><strong>{events.length}</strong><span>حدثًا</span></div><div><strong>{alerts.length}</strong><span>تنبيه</span></div><div><strong>{lessonScore}%</strong><span>تقدمك</span></div></div>
      </section>

      <section className="scope-notice soc-simulation-notice">
        <WifiOff size={20} /><div><strong>مختبر آمن ببيانات تركيبية — لا يراقب جهازك</strong><p>الأجهزة والعناوين والحسابات والأوامر المعروضة وهمية. «العزل» و«إلغاء الجلسة» و«الحظر» تسجّل نتيجة تعليمية فقط؛ التنفيذ الحقيقي يحتاج EDR Agent وSIEM وخادم تكامل وصلاحيات مؤسسية.</p></div>
      </section>

      <section className="soc-pipeline" aria-label="مسار عمليات مركز الأمن">
        <article><span><Laptop size={19} /></span><div><small>1. Collect</small><strong>EDR Telemetry</strong><p>عملية، ملف، شبكة، هوية</p></div></article><i><ChevronLeft size={18} /></i>
        <article><span><Network size={19} /></span><div><small>2. Normalize</small><strong>SIEM Events</strong><p>حقول موحدة وسياق زمني</p></div></article><i><ChevronLeft size={18} /></i>
        <article><span><ShieldAlert size={19} /></span><div><small>3. Detect</small><strong>Correlation Alert</strong><p>قاعدة + أدلة + خطورة</p></div></article><i><ChevronLeft size={18} /></i>
        <article><span><Bot size={19} /></span><div><small>4. Respond</small><strong>SOAR Playbook</strong><p>موافقة، احتواء، تدقيق</p></div></article>
      </section>

      <section className="soc-scenario-panel">
        <div className="section-heading"><div><span>اختر مهمة المحلل</span><h3>سيناريوهات التدريب</h3></div><span className="soc-data-chip"><Fingerprint size={14} /> Synthetic dataset</span></div>
        <div className="soc-scenario-grid">
          {SOC_SCENARIOS.map((item) => <button key={item.id} className={scenarioId === item.id ? "active" : ""} onClick={() => chooseScenario(item.id)}><span>{item.shortTitle}</span><strong>{item.title}</strong><p>{item.description}</p><div><small>{item.difficulty}</small><code>{item.technique}</code></div></button>)}
        </div>
        <div className="soc-mission-bar"><div><Radar size={20} /><span><small>هدف المهمة الحالية</small><strong>{scenario.objective}</strong></span></div><button onClick={() => loadScenario()}><RefreshCw size={16} /> إعادة تشغيل البيانات</button></div>
      </section>

      <nav className="soc-tabs" aria-label="أقسام مختبر SOC">
        {tabItems.map((item) => { const Icon = item.icon; return <button key={item.id} className={tab === item.id ? "active" : ""} onClick={() => setTab(item.id)}><Icon size={17} />{item.label}</button>; })}
      </nav>

      {tab === "edr" && (
        <>
          <section className="soc-kpis">
            <article><Activity size={20} /><div><strong>{events.filter((event) => event.source === "EDR").length}</strong><span>قياسات EDR</span></div></article>
            <article><Laptop size={20} /><div><strong>{endpoints.length}</strong><span>نقاط طرفية</span></div></article>
            <article><ShieldAlert size={20} /><div><strong>{endpoints.filter((endpoint) => endpoint.status === "at-risk").length}</strong><span>تحتاج تحقيقًا</span></div></article>
            <article><LockKeyhole size={20} /><div><strong>{endpoints.filter((endpoint) => endpoint.status === "isolated").length}</strong><span>معزولة في المحاكاة</span></div></article>
          </section>
          <section className="soc-two-column">
            <div className="soc-panel">
              <div className="section-heading"><div><span>Endpoint Inventory</span><h3>حالة الأجهزة والحساس</h3></div><Laptop size={19} /></div>
              <div className="endpoint-list">{endpoints.map((endpoint) => <article key={endpoint.id}><div className={`endpoint-risk ${statusTone(endpoint.status)}`}><strong>{endpoint.risk}</strong><small>Risk</small></div><div className="endpoint-copy"><span><b>{endpoint.hostname}</b><small>{endpoint.os} • {endpoint.user}</small></span><p>{endpoint.sensor} • شوهد {endpoint.lastSeen}</p><em className={statusTone(endpoint.status)}>{endpointStatusLabel[endpoint.status]}</em></div><div className="endpoint-actions">{endpoint.status !== "isolated" ? <button onClick={() => isolateEndpoint(endpoint.hostname)}><LockKeyhole size={14} /> عزل محاكى</button> : <button className="restore" onClick={() => patchEndpoint(endpoint.hostname, "healthy")}><RefreshCw size={14} /> تراجع</button>}</div></article>)}</div>
            </div>
            <div className="soc-panel process-panel">
              <div className="section-heading"><div><span>Process & File Timeline</span><h3>شجرة السلوك الطرفي</h3></div><Activity size={19} /></div>
              {!processEvents.length ? <div className="soc-empty"><CircleHelp size={26} /><p>هذا السيناريو يعتمد على هوية أو سحابة أكثر من قياسات EDR.</p></div> : <div className="process-tree">{processEvents.map((event, index) => <article key={event.id} className={event.severity}><span>{index + 1}</span><div><small>{event.time} • {event.technique}</small><strong>{event.summary}</strong><p>{event.detail}</p><code>{String(event.fields.process ?? event.fields.path ?? event.action)}</code></div></article>)}</div>}
            </div>
          </section>
          <section className="soc-explainer"><Fingerprint size={21} /><div><strong>ماذا يفعل EDR هنا؟</strong><p>يعطيك السياق منخفض المستوى: من شغّل العملية؟ ما الأب؟ ما الملف الذي كُتب؟ وإلى أين اتصل؟ لكنه لا يحسم النية وحده؛ لذلك تُرسل القياسات إلى SIEM للربط مع الهوية والشبكة والسحابة.</p></div><button onClick={() => setTab("siem")}>انتقل إلى SIEM <ChevronLeft size={15} /></button></section>
        </>
      )}

      {tab === "siem" && (
        <>
          <section className="soc-query-panel">
            <div className="section-heading"><div><span>صيغة أمين التعليمية — ليست KQL أو SPL</span><h3>ابحث في الأحداث الموحدة</h3></div><ScanSearch size={20} /></div>
            <div className="soc-query-box"><ScanSearch size={18} /><input dir="ltr" value={query} onChange={(event) => applyQuery(event.target.value)} placeholder="مثال: source:EDR host.name:FIN-LAP-07 severity:high" /><span>{visibleEvents.length}/{events.length}</span></div>
            <div className="soc-query-examples"><span>جرّب:</span><button onClick={() => applyQuery("source:EDR")}>source:EDR</button><button onClick={() => applyQuery("severity:critical")}>severity:critical</button><button onClick={() => applyQuery("action:login_failure")}>action:login_failure</button><button onClick={() => applyQuery("technique:T1486")}>technique:T1486</button><button onClick={() => applyQuery("")}>مسح</button></div>
          </section>
          <section className="soc-siem-grid">
            <div className="soc-panel rule-panel">
              <div className="section-heading"><div><span>Detection Engineering</span><h3>قواعد الارتباط</h3></div><ListChecks size={19} /></div>
              <div className="rule-list">{DETECTION_RULES.map((rule) => <article key={rule.id} className={enabledRules.includes(rule.id) ? "enabled" : "disabled"}><button className="rule-switch" aria-label={`تبديل ${rule.title}`} onClick={() => toggleRule(rule.id)}><i /></button><div><span><code>{rule.id}</code><em className={rule.severity}>{severityLabel[rule.severity]}</em></span><strong>{rule.title}</strong><p>{rule.description}</p><small>{rule.dataSources.join(" • ")} • {rule.technique}</small></div></article>)}</div>
            </div>
            <div className="soc-panel event-panel">
              <div className="section-heading"><div><span>Normalized Events</span><h3>الخط الزمني</h3></div><span className="soc-count">{visibleEvents.length}</span></div>
              <div className="event-table"><div className="event-row event-head"><span>الوقت</span><span>المصدر</span><span>الحدث</span><span>الأصل/المستخدم</span></div>{visibleEvents.map((event) => <button key={event.id} className={`event-row ${event.severity}`} title={event.detail}><time>{event.time}</time><span>{sourceLabel[event.source]}</span><span><strong>{event.summary}</strong><small>{event.action} • {event.technique}</small></span><span><b>{event.host}</b><small>{event.user}</small></span></button>)}</div>
            </div>
          </section>
          <section className="soc-panel alert-console">
            <div className="section-heading"><div><span>Alert Triage</span><h3>التنبيهات والأدلة</h3></div><Siren size={20} /></div>
            {!alerts.length ? <div className="soc-empty"><ShieldCheck size={27} /><p>لا يوجد تنبيه بالقواعد المفعلة. هذا لا يعني أن البيئة آمنة؛ قد تكون هناك فجوة كشف.</p></div> : <div className="alert-grid">{alerts.map((alert) => <article key={alert.id} className={selectedAlert?.id === alert.id ? "selected" : ""} onClick={() => setSelectedAlertId(alert.id)}><div className={`alert-score ${alert.severity}`}><strong>{alert.score}</strong><small>{severityLabel[alert.severity]}</small></div><div><span><code>{alert.ruleId}</code><small>{alert.technique}</small></span><h4>{alert.title}</h4><p>{alert.eventIds.length} أدلة مترابطة • {alert.host} • {alert.user}</p></div><select aria-label={`حالة ${alert.title}`} value={alert.status} onClick={(event) => event.stopPropagation()} onChange={(event) => patchAlert(alert.id, event.target.value as SocAlertStatus)}>{Object.entries(alertStatusLabel).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></article>)}</div>}
            {selectedAlert && <div className="selected-alert-evidence"><div><ShieldAlert size={19} /><span><strong>{selectedAlert.title}</strong><p>{selectedAlert.description}</p></span></div><div>{events.filter((event) => selectedAlert.eventIds.includes(event.id)).map((event) => <span key={event.id}><time>{event.time}</time><b>{event.summary}</b><small>{event.source} • {event.technique}</small></span>)}</div><button onClick={() => { patchAlert(selectedAlert.id, "incident"); setTab("soar"); }}>تحويل إلى حادث وتشغيل SOAR <ChevronLeft size={15} /></button></div>}
          </section>
        </>
      )}

      {tab === "soar" && (
        <section className="soc-soar-layout">
          <div className="soc-panel playbook-console">
            <div className="section-heading"><div><span>Orchestration with guardrails</span><h3>Playbook الاستجابة</h3></div><Bot size={20} /></div>
            {!selectedAlert ? <div className="soc-empty"><CircleHelp size={28} /><p>فعّل قاعدة كشف وشغّل سيناريو أولًا لإنشاء تنبيه.</p></div> : !run ? <div className="playbook-start"><span><ShieldAlert size={29} /></span><small>{selectedAlert.ruleId} • {severityLabel[selectedAlert.severity]}</small><h4>{selectedAlert.title}</h4><p>سيبدأ الإثراء وحفظ الأدلة تلقائيًا، ثم يتوقف قبل الإجراءات عالية الأثر حتى توافق أنت كمحلل.</p><button onClick={startPlaybook}><Play size={16} /> تشغيل Playbook المحاكى</button></div> : <><div className="playbook-run-head"><div><small>الحالة</small><strong>{run.status === "completed" ? "اكتمل داخل المحاكاة" : "قيد التنفيذ"}</strong></div><span>{run.steps.filter((step) => step.status === "done" || step.status === "skipped").length}/{run.steps.length}</span></div><div className="playbook-steps">{run.steps.map((step, index) => <article key={step.id} className={step.status}><span>{step.status === "done" ? <CheckCircle2 size={17} /> : step.status === "awaiting" ? <AlertTriangle size={17} /> : index + 1}</span><div><small>{step.mode === "automatic" ? "آلي محاكى" : "يتطلب محللًا"} • {stepStatusLabel[step.status]}</small><strong>{step.title}</strong><p>{step.description}</p></div></article>)}</div>{run.steps.some((step) => step.status === "awaiting") && <div className="approval-gate"><AlertTriangle size={20} /><div><strong>نقطة قرار بشرية</strong><p>راجع الأصل والأثر والأدلة. في بيئة حقيقية يجب أن يكون هناك نطاق وتراجع وسجل موافقة.</p></div><button className="approve" onClick={() => decideApproval(true)}>موافقة وتنفيذ</button><button className="reject" onClick={() => decideApproval(false)}>رفض وتجاوز</button></div>}{run.status === "completed" && <div className="playbook-complete"><ShieldCheck size={21} /><div><strong>اكتملت الدورة</strong><p>انتقل إلى سجل التدقيق وراجع ما نُفذ تلقائيًا وما وافق عليه المحلل.</p></div></div>}</>}
          </div>
          <aside className="soc-panel audit-panel">
            <div className="section-heading"><div><span>Immutable-style trail</span><h3>سجل القرار</h3></div><FileCheck2 size={19} /></div>
            {!run ? <div className="soc-empty"><ListChecks size={26} /><p>سيظهر هنا سبب كل إجراء ومن وافق عليه وتسلسل التنفيذ.</p></div> : <div className="soar-audit">{run.audit.map((entry, index) => <div key={`${entry}-${index}`}><span>{index + 1}</span><p>{entry}</p></div>)}</div>}
            {endpoints.some((endpoint) => endpoint.status === "isolated") && <button className="rollback-button" onClick={() => { setEndpoints((current) => current.map((endpoint) => endpoint.status === "isolated" ? { ...endpoint, status: "healthy", risk: 8 } : endpoint)); notify("تم التراجع عن العزل المحاكى"); }}><RefreshCw size={15} /> تراجع عن العزل المحاكى</button>}
          </aside>
        </section>
      )}

      {tab === "learn" && (
        <>
          <section className="soc-learning-hero"><div className="soc-learning-score"><Gauge size={25} /><strong>{lessonScore}%</strong><span>تقدم المختبر</span></div><div><span>الهدف ليس الضغط على الأزرار فقط</span><h3>افهم مسؤولية كل طبقة وحدودها</h3><p>المحلل الجيد يثبت فرضيته من أكثر من مصدر، يقلل الإيجابيات الكاذبة، ويوثق سبب أي إجراء عالي الأثر.</p></div></section>
          <section className="soc-learning-grid">
            <article><span><Laptop size={21} /></span><small>EDR</small><strong>يرى ما يحدث على الجهاز</strong><p>عمليات وملفات واتصالات وهوية محلية، مع قدرات تحقيق واستجابة على النقطة الطرفية.</p></article>
            <article><span><Radar size={21} /></span><small>SIEM</small><strong>يربط المشهد كاملًا</strong><p>يجمع ويطبع ويبحث ويربط أحداث EDR والهوية والشبكة والسحابة لإنتاج تنبيه قابل للتحقيق.</p></article>
            <article><span><Bot size={21} /></span><small>SOAR</small><strong>ينظم الاستجابة</strong><p>ينفذ Playbooks عبر الأدوات، مع موافقات وحدود وتراجع وسجل تدقيق.</p></article>
            <article><span><UsersRound size={21} /></span><small>Analyst</small><strong>يقرر ويتحمل المسؤولية</strong><p>يفهم السياق ويصنف التنبيه ويوافق على الإجراءات ويتابع الاحتواء والاستعادة والدروس.</p></article>
          </section>
          <section className="soc-two-column">
            <div className="soc-panel exercise-panel"><div className="section-heading"><div><span>مهام عملية</span><h3>قائمة إكمال الدرس</h3></div><FileCheck2 size={19} /></div><div><p className={progress.scenario ? "done" : ""}><span>{progress.scenario ? <CheckCircle2 size={17} /> : "1"}</span><b>شغّل سيناريو وافهم مصادر القياس</b><small>غيّر السيناريو ولاحظ اختلاف EDR عن الهوية والسحابة.</small></p><p className={progress.query ? "done" : ""}><span>{progress.query ? <CheckCircle2 size={17} /> : "2"}</span><b>نفّذ بحثًا في SIEM</b><small>رشح حسب المصدر أو المضيف أو الخطورة أو التقنية.</small></p><p className={progress.triage ? "done" : ""}><span>{progress.triage ? <CheckCircle2 size={17} /> : "3"}</span><b>صنّف التنبيه</b><small>ابدأ تحقيقًا أو اعتبره سليمًا أو حوّله إلى حادث.</small></p><p className={progress.playbook ? "done" : ""}><span>{progress.playbook ? <CheckCircle2 size={17} /> : "4"}</span><b>أكمل Playbook مع الموافقات</b><small>راجع سجل القرار ثم جرّب التراجع عن العزل.</small></p></div></div>
            <div className="soc-panel analyst-notes"><div className="section-heading"><div><span>أسئلة المحلل</span><h3>قبل أن تضغط «عزل»</h3></div><CircleHelp size={19} /></div><ul><li>هل الدليل من مصدر واحد أم توجد إشارات مستقلة؟</li><li>هل الأصل حرج؟ وما أثر قطعه على العمل أو السلامة؟</li><li>هل الحساب بشري أم خدمي؟ وهل هناك بديل استمرارية؟</li><li>هل حُفظت الأدلة وهل الإجراء قابل للتراجع؟</li><li>من يملك صلاحية الموافقة ومتى يجب التصعيد؟</li></ul></div>
          </section>
          <section className="soc-sources"><strong>مراجع التعلم الرسمية</strong><a href="https://www.cisa.gov/resources-tools/resources/guidance-siem-and-soar-implementation" target="_blank" rel="noreferrer">CISA — SIEM & SOAR</a><a href="https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events" target="_blank" rel="noreferrer">Microsoft — Sysmon Events</a><a href="https://csrc.nist.gov/pubs/sp/800/61/r3/final" target="_blank" rel="noreferrer">NIST SP 800-61r3</a><a href="https://attack.mitre.org/" target="_blank" rel="noreferrer">MITRE ATT&CK</a></section>
        </>
      )}
    </div>
  );
}
