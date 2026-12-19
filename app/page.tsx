"use client";

import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  Award,
  BookOpen,
  BookOpenCheck,
  Building2,
  Check,
  CheckCircle2,
  ChevronLeft,
  CircleHelp,
  ClipboardCheck,
  ClipboardCopy,
  CreditCard,
  DatabaseBackup,
  Download,
  Eye,
  EyeOff,
  ExternalLink,
  File,
  FileArchive,
  FileCheck2,
  FileKey2,
  FileSearch,
  FileText,
  Fingerprint,
  Gauge,
  GraduationCap,
  HardDrive,
  HeartPulse,
  History,
  Info,
  KeyRound,
  LayoutDashboard,
  Lightbulb,
  Link2,
  ListChecks,
  Lock,
  LockKeyhole,
  Menu,
  MailWarning,
  MessageSquareWarning,
  Plus,
  Radar,
  RefreshCw,
  ScanSearch,
  Save,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
  UserRound,
  Vault,
  WifiOff,
  X,
} from "lucide-react";
import { isAndroidApp, saveFile } from "./save-file";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  addFileToVault,
  addNoteToVault,
  analyzePassword,
  analyzeThreat,
  changeVaultPassword,
  checkPwnedPassword,
  clearSecurityEvents,
  decryptVaultItem,
  exportVaultBackup,
  getSecurityEvents,
  getVaultSecurityInfo,
  importVaultBackup,
  loadPersonalRecords,
  listVaultItems,
  removePersonalRecord,
  removeVaultItem,
  savePersonalRecord,
  scanSensitiveText,
  unlockOrCreateVault,
  vaultExists,
  type SensitiveFinding,
  type ThreatReport,
  type PersonalRecord,
  type SecurityEvent,
  type VaultItem,
} from "./security";
import {
  analyzeEmail,
  scanFile,
  type AuthStatus,
  type EmailScanReport,
  type FileScanReport,
  type ScanFinding,
} from "./scanners";
import SecurityProgramModule from "./security-program-module";
import SocLabModule from "./soc-lab-module";

type Section = "dashboard" | "vault" | "file-scan" | "exposure" | "email" | "analyzer" | "learn" | "soc-lab" | "program" | "compliance";
type AppStats = { vaultReady: boolean; vaultCount: number; backupReady: boolean; learnScore: number | null };
type InstallPromptEvent = Event & { prompt: () => Promise<void>; userChoice: Promise<{ outcome: "accepted" | "dismissed" }> };

const navigation = [
  { id: "dashboard" as Section, label: "لوحة الحماية", icon: LayoutDashboard },
  { id: "vault" as Section, label: "الخزنة المشفرة", icon: Vault },
  { id: "file-scan" as Section, label: "فحص الملفات", icon: FileSearch },
  { id: "exposure" as Section, label: "فحص التسرب", icon: ScanSearch },
  { id: "email" as Section, label: "فحص البريد", icon: MailWarning },
  { id: "analyzer" as Section, label: "محلل الاحتيال", icon: MessageSquareWarning },
  { id: "learn" as Section, label: "مركز الوعي", icon: BookOpenCheck },
  { id: "soc-lab" as Section, label: "مختبر SOC", icon: Radar },
  { id: "program" as Section, label: "البرنامج الأمني", icon: Building2 },
  { id: "compliance" as Section, label: "مركز الضوابط", icon: ClipboardCheck },
];

const sectionNames: Record<Section, string> = {
  dashboard: "لوحة الحماية",
  vault: "الخزنة المشفرة",
  "file-scan": "فحص الملفات",
  exposure: "فحص التسرب",
  email: "فحص البريد",
  analyzer: "محلل الاحتيال",
  learn: "مركز الوعي",
  "soc-lab": "مختبر EDR وSIEM وSOAR",
  program: "البرنامج الأمني المؤسسي",
  compliance: "مركز الضوابط",
};

function ScoreRing({ value, small = false }: { value: number; small?: boolean }) {
  const circumference = 2 * Math.PI * 54;
  const offset = circumference - (value / 100) * circumference;
  return (
    <div className={small ? "score-ring score-ring-small" : "score-ring"} role="img" aria-label={small ? value + " من 100" : "تقدّم إعداد الحماية " + value + " من 100"}>
      <svg viewBox="0 0 128 128" aria-hidden="true">
        <circle className="score-track" cx="64" cy="64" r="54" />
        <circle className="score-value" cx="64" cy="64" r="54" strokeDasharray={circumference} strokeDashoffset={offset} />
      </svg>
      <div className="score-copy"><strong>{value}</strong><span>من 100</span></div>
    </div>
  );
}

function AppMark() {
  return <div className="app-mark" aria-hidden="true"><ShieldCheck size={24} strokeWidth={2.2} /></div>;
}

function formatBytes(size: number) {
  if (size < 1024) return size + " بايت";
  if (size < 1024 * 1024) return (size / 1024).toFixed(1) + " ك.ب";
  return (size / (1024 * 1024)).toFixed(1) + " م.ب";
}

function maskProtectedValue(value: string) {
  const compact = value.replace(/\s+/g, " ").trim();
  if (!compact) return "••••••••";
  if (compact.length <= 4) return "••••";
  return `•••••••• ${compact.slice(-4)}`;
}

function generateSecurePassword(length = 20) {
  const groups = ["ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!@#$%^&*_-+="];
  const all = groups.join("");
  const randomIndex = (size: number) => {
    const limit = 256 - (256 % size);
    const byte = new Uint8Array(1);
    do { crypto.getRandomValues(byte); } while (byte[0] >= limit);
    return byte[0] % size;
  };
  const characters = groups.map((group) => group[randomIndex(group.length)]);
  while (characters.length < length) characters.push(all[randomIndex(all.length)]);
  for (let index = characters.length - 1; index > 0; index -= 1) {
    const swap = randomIndex(index + 1);
    [characters[index], characters[swap]] = [characters[swap], characters[index]];
  }
  return characters.join("");
}

export default function Home() {
  const [section, setSection] = useState<Section>("dashboard");
  const [vaultSession, setVaultSession] = useState(0);
  const [menuOpen, setMenuOpen] = useState(false);
  const [notice, setNotice] = useState("");
  const menuButton = useRef<HTMLButtonElement>(null);
  const closeMenuButton = useRef<HTMLButtonElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const [installPrompt, setInstallPrompt] = useState<InstallPromptEvent | null>(null);
  const [stats, setStats] = useState<AppStats>({ vaultReady: false, vaultCount: 0, backupReady: false, learnScore: null });
  const [currentDate, setCurrentDate] = useState("اليوم");

  const refreshStats = async () => {
    let ready = false;
    let count = 0;
    try {
      ready = await vaultExists();
      if (ready) count = (await listVaultItems()).length;
    } catch { /* The vault screen provides storage errors and recovery details. */ }
    setStats({
      vaultReady: ready,
      vaultCount: count,
      backupReady: Boolean(localStorage.getItem("haseen.backup.date")),
      learnScore: localStorage.getItem("haseen.learn.score") === null ? null : Number(localStorage.getItem("haseen.learn.score")),
    });
  };

  useEffect(() => {
    const statsTimer = window.setTimeout(() => void refreshStats(), 0);
    const dateTimer = window.setTimeout(
      () => setCurrentDate(new Intl.DateTimeFormat("ar-SA", { weekday: "long", day: "numeric", month: "long" }).format(new Date())),
      0,
    );
    if (!isAndroidApp() && "serviceWorker" in navigator && process.env.NODE_ENV === "production") {
      void navigator.serviceWorker.register("/sw.js").catch(() => undefined);
    }
    const onInstall = (event: Event) => {
      event.preventDefault();
      setInstallPrompt(event as InstallPromptEvent);
    };
    window.addEventListener("beforeinstallprompt", onInstall);
    return () => {
      window.removeEventListener("beforeinstallprompt", onInstall);
      window.clearTimeout(statsTimer);
      window.clearTimeout(dateTimer);
    };
  }, []);

  useEffect(() => {
    if (!menuOpen) return;
    closeMenuButton.current?.focus();
    const desktop = window.matchMedia("(min-width: 821px)");
    const reset = () => { if (desktop.matches) setMenuOpen(false); };
    desktop.addEventListener("change", reset);
    return () => desktop.removeEventListener("change", reset);
  }, [menuOpen]);

  const closeMenu = () => {
    setMenuOpen(false);
    window.requestAnimationFrame(() => menuButton.current?.focus());
  };

  const openSection = (next: Section) => {
    setSection(next);
    setMenuOpen(false);
    if (menuOpen) window.requestAnimationFrame(() => heading.current?.focus());
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const showNotice = useCallback((message: string) => {
    setNotice(message);
    window.setTimeout(() => setNotice(""), 3600);
  }, []);

  const endSession = useCallback(() => setVaultSession((n) => n + 1), []);

  const installApp = async () => {
    if (!installPrompt) return;
    await installPrompt.prompt();
    const choice = await installPrompt.userChoice;
    if (choice.outcome === "accepted") showNotice("تمت إضافة أمين إلى جهازك");
    setInstallPrompt(null);
  };

  return (
    <div className="app-shell" dir="rtl">
      {notice && <div className="toast" role="status"><CheckCircle2 size={18} />{notice}</div>}

      <aside id="main-sidebar" className={menuOpen ? "sidebar sidebar-open" : "sidebar"} onKeyDown={(event) => { if (menuOpen && event.key === "Escape") closeMenu(); }}>
        <div className="brand-row">
          <AppMark />
          <div><strong>أمين <small className="version-label" dir="ltr">v1.0.0</small></strong><span>حماية شخصية بوعي وثقة</span></div>
          <button ref={closeMenuButton} className="icon-button close-menu" onClick={closeMenu} aria-label="إغلاق القائمة"><X size={20} /></button>
        </div>

        <div className="device-status">
          <span className="status-dot" />
          <div><strong>المعالجة محلية</strong><span>فحص الملفات التي تختارها</span></div>
        </div>

        <nav className="main-nav" aria-label="التنقل الرئيسي">
          <span className="nav-caption">مساحة الحماية</span>
          {navigation.map((item) => {
            const Icon = item.icon;
            const badge = item.id === "vault" && stats.vaultCount ? String(stats.vaultCount) : "";
            return (
              <button key={item.id} aria-current={section === item.id ? "page" : undefined} className={section === item.id ? "nav-item active" : "nav-item"} onClick={() => openSection(item.id)}>
                <Icon size={20} /><span>{item.label}</span>{badge && <b className="nav-badge">{badge}</b>}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-spacer" />
        <div className="sidebar-note"><LockKeyhole size={17} /><p>الخزنة والفحوص تعمل محليًا. فحص سجل تسرب كلمة المرور يتصل بخدمة خارجية بعد موافقتك.</p></div>
      </aside>

      {menuOpen && <div className="sidebar-backdrop" aria-hidden="true" onPointerDown={closeMenu} />}

      <main className="main-area" inert={menuOpen}>
        <header className="topbar">
          <div className="topbar-title">
            <button ref={menuButton} className="icon-button menu-button" onClick={() => setMenuOpen(true)} aria-label="فتح القائمة" aria-expanded={menuOpen} aria-controls="main-sidebar"><Menu size={22} /></button>
            <div><span>{currentDate}</span><h1 ref={heading} tabIndex={-1}>{sectionNames[section]}</h1></div>
          </div>
          <div className="topbar-actions">
            {installPrompt && <button className="install-button" onClick={installApp}><Download size={15} /> تثبيت التطبيق</button>}
            <div className="local-badge"><Fingerprint size={16} /> تشفير محلي</div>
          </div>
        </header>

        <div className="page-content">
          {section === "dashboard" && <Dashboard stats={stats} onOpen={openSection} />}
          {section === "vault" && <VaultModule key={vaultSession} onLock={endSession} onStats={refreshStats} notify={showNotice} />}
          {section === "file-scan" && <FileScanModule />}
          {section === "exposure" && <ExposureModule />}
          {section === "email" && <EmailScanModule />}
          {section === "analyzer" && <AnalyzerModule />}
          {section === "learn" && <LearnModule onStats={refreshStats} />}
          {section === "soc-lab" && <SocLabModule notify={showNotice} />}
          {section === "program" && <SecurityProgramModule notify={showNotice} />}
          {section === "compliance" && <ComplianceModule />}
        </div>
      </main>
      <nav className="phone-nav" aria-label="التنقل السريع" inert={menuOpen}>
        {([
          ["dashboard", "الرئيسية", LayoutDashboard],
          ["analyzer", "الرسائل", MessageSquareWarning],
          ["file-scan", "الملفات", FileSearch],
          ["vault", "الخزنة", Vault],
        ] as const).map(([id, title, Icon]) => (
          <button key={id} aria-current={section === id ? "page" : undefined} onClick={() => openSection(id)}>
            <Icon size={21} aria-hidden="true" />{title}
          </button>
        ))}
        <button aria-controls="main-sidebar" aria-expanded={menuOpen} onClick={() => setMenuOpen(true)}><Menu size={21} aria-hidden="true" />المزيد</button>
      </nav>
    </div>
  );
}

function Dashboard({ stats, onOpen }: { stats: AppStats; onOpen: (section: Section) => void }) {
  const score = [stats.vaultReady, stats.vaultCount > 0, stats.backupReady, stats.learnScore !== null].filter(Boolean).length * 25;
  const confidentiality = stats.vaultReady ? 100 : 0;
  const integrity = stats.vaultCount ? 100 : 0;
  const availability = stats.backupReady ? 100 : 0;
  const missing = 4 - score / 25;

  return (
    <div className="dashboard-view">
      <section className="hero-card">
        <div className="hero-copy">
          <div className="eyebrow"><Sparkles size={16} /> ملخص الخصوصية</div>
          <h2>بياناتك تبقى لك.</h2>
          <p>افحص رسالة مشبوهة أو ملفًا تختاره، واحفظ ملاحظاتك في خزنة مشفّرة على جهازك.</p>
          <div className="hero-actions">
            <button className="primary-button" onClick={() => onOpen("file-scan")}>افحص ملفًا من جهازك <ArrowLeft size={18} /></button>
            <button className="secondary-button" onClick={() => onOpen("vault")}>{stats.vaultReady ? "افتح الخزنة" : "أنشئ خزنتك"}</button>
          </div>
        </div>
        <div className="hero-score">
          <ScoreRing value={score} />
          <div><strong>تقدّم إعداد الحماية</strong><span>{missing === 0 ? "أكملت خطوات الإعداد الأساسية" : missing === 1 ? "بقيت خطوة واحدة" : "الخطوات المتبقية: " + missing.toLocaleString("ar-SA")}</span></div>
        </div>
      </section>

      <section className="metrics-grid" aria-label="ركائز أمن المعلومات">
        <MetricCard kind="confidentiality" icon={LockKeyhole} value={confidentiality} title="السرية" description="تشفير البيانات ومنع الاطلاع غير المصرح." note={stats.vaultReady ? "الخزنة المحلية جاهزة" : "أنشئ خزنة مشفرة"} good={stats.vaultReady} />
        <MetricCard kind="integrity" icon={ShieldCheck} value={integrity} title="السلامة" description="اكتشاف أي تغيير غير متوقع في ملفاتك." note={stats.vaultCount ? "بصمة رقمية لكل عنصر" : "أضف ملفًا للتحقق منه"} good={Boolean(stats.vaultCount)} />
        <MetricCard kind="availability" icon={DatabaseBackup} value={availability} title="التوافر" description="نسخة احتياطية مشفرة عند الحاجة إليها." note={stats.backupReady ? "سبق طلب تصدير نسخة" : "أنشئ أول نسخة احتياطية"} good={stats.backupReady} />
      </section>

      <section className="content-grid">
        <div className="panel quick-panel">
          <div className="panel-heading"><div><span>إجراءات سريعة</span><h3>ماذا تريد أن تحمي اليوم؟</h3></div></div>
          <div className="quick-actions">
            <button onClick={() => onOpen("file-scan")}><span className="quick-icon teal"><FileSearch size={22} /></span><span><strong>افحص ملفًا</strong><small>بصمة ونوع وماكرو محليًا</small></span><ChevronLeft size={19} /></button>
            <button onClick={() => onOpen("email")}><span className="quick-icon amber"><MailWarning size={22} /></span><span><strong>افحص بريدًا كاملًا</strong><small>SPF وDKIM وDMARC والروابط</small></span><ChevronLeft size={19} /></button>
            <button onClick={() => onOpen("exposure")}><span className="quick-icon blue"><KeyRound size={22} /></span><span><strong>افحص كلمة مرور</strong><small>دون إرسالها كاملة</small></span><ChevronLeft size={19} /></button>
            <button onClick={() => onOpen("program")}><span className="quick-icon purple"><Building2 size={22} /></span><span><strong>ابنِ برنامجك الأمني</strong><small>7 ركائز وسجلات مشفرة</small></span><ChevronLeft size={19} /></button>
            <button onClick={() => onOpen("soc-lab")}><span className="quick-icon blue"><Radar size={22} /></span><span><strong>حلّل حادثًا في SOC</strong><small>من EDR إلى SIEM ثم SOAR ببيانات تركيبية</small></span><ChevronLeft size={19} /></button>
            <button onClick={() => onOpen("vault")}><span className="quick-icon teal"><FileKey2 size={22} /></span><span><strong>أمّن بياناتك الشخصية</strong><small>ملفات وهوية وبيانات مالية مشفرة</small></span><ChevronLeft size={19} /></button>
          </div>
        </div>

        <div className="panel activity-panel">
          <div className="panel-heading"><div><span>حالة الأدوات</span><h3>تقدمك الأمني</h3></div><Activity size={21} /></div>
          <div className="activity-list">
            <ActivityRow icon={Vault} title="الخزنة المحلية" detail={stats.vaultReady ? stats.vaultCount + " عناصر مشفرة" : "لم تُنشأ بعد"} safe={stats.vaultReady} />
            <ActivityRow icon={DatabaseBackup} title="النسخة الاحتياطية" detail={stats.backupReady ? "سبق طلب التصدير" : "ينصح بإنشائها"} safe={stats.backupReady} />
            <ActivityRow icon={Gauge} title="اختبار الوعي" detail={stats.learnScore !== null ? stats.learnScore + "% آخر نتيجة" : "لم يبدأ بعد"} safe={stats.learnScore !== null} />
          </div>
        </div>
      </section>

      <section className="principle-strip">
        <span className="principle-icon"><ShieldCheck size={22} /></span>
        <div><strong>خصوصية أولًا ومواءمة استرشادية مع ضوابط NCA</strong><p>الخزنة وفحص الملفات والبريد يعملان داخل متصفحك. مركز الضوابط يبيّن ما هو منفذ وما يتطلب إجراءات مؤسسية.</p></div>
        <button className="verified-label" onClick={() => onOpen("compliance")}><ClipboardCheck size={16} /> عرض مركز الضوابط</button>
      </section>
    </div>
  );
}

function MetricCard({ kind, icon: Icon, value, title, description, note, good }: { kind: string; icon: typeof Lock; value: number; title: string; description: string; note: string; good: boolean }) {
  return (
    <article className={"metric-card " + kind}>
      <div className="metric-head"><span><Icon size={20} /></span><em>{good ? "مكتمل" : "لم يكتمل"}</em></div>
      <h3>{title}</h3><p>{description}</p>
      <div className="meter"><i style={{ width: value + "%" }} /></div>
      <small>{good ? <Check size={14} /> : <AlertTriangle size={14} />}{note}</small>
    </article>
  );
}

function ActivityRow({ icon: Icon, title, detail, safe }: { icon: typeof Lock; title: string; detail: string; safe: boolean }) {
  return <div><span className={safe ? "activity-icon safe" : "activity-icon pending"}><Icon size={17} /></span><p><strong>{title}</strong><small>{detail}</small></p><time>{safe ? "مفعّل" : "إجراء"}</time></div>;
}

function ModuleHeader({ eyebrow, title, description, icon: Icon, badge }: { eyebrow: string; title: string; description: string; icon: typeof Lock; badge: string }) {
  return (
    <section className="module-header">
      <div className="module-header-icon"><Icon size={28} /></div>
      <div><span>{eyebrow}</span><h2>{title}</h2><p>{description}</p></div>
      <div className="module-badge"><Fingerprint size={15} />{badge}</div>
    </section>
  );
}

function VaultModule({ onStats, notify, onLock }: { onLock: () => void; onStats: () => Promise<void>; notify: (message: string) => void }) {
  const [exists, setExists] = useState<boolean | null>(null);
  const [key, setKey] = useState<CryptoKey | null>(null);
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [items, setItems] = useState<VaultItem[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [dragging, setDragging] = useState(false);
  const [noteOpen, setNoteOpen] = useState(false);
  const [noteTitle, setNoteTitle] = useState("");
  const [noteContent, setNoteContent] = useState("");
  const [vaultTab, setVaultTab] = useState<"files" | "personal" | "security">("files");
  const [personalRecords, setPersonalRecords] = useState<PersonalRecord[]>([]);
  const [personalOpen, setPersonalOpen] = useState(false);
  const [personalCategory, setPersonalCategory] = useState<PersonalRecord["category"]>("هوية");
  const [personalClassification, setPersonalClassification] = useState<PersonalRecord["classification"]>("سري");
  const [personalLabel, setPersonalLabel] = useState("");
  const [personalValue, setPersonalValue] = useState("");
  const [revealedRecord, setRevealedRecord] = useState<string | null>(null);
  const [newPassword, setNewPassword] = useState("");
  const [newPasswordConfirmation, setNewPasswordConfirmation] = useState("");
  const [securityEvents, setSecurityEvents] = useState<SecurityEvent[]>([]);
  const [securityInfo, setSecurityInfo] = useState(getVaultSecurityInfo());
  const fileInput = useRef<HTMLInputElement>(null);
  const backupInput = useRef<HTMLInputElement>(null);
  const restoreDialog = useRef<HTMLDialogElement>(null);
  const [restoreFile, setRestoreFile] = useState<File | null>(null);
  const [restorePassword, setRestorePassword] = useState("");
  const [restoreError, setRestoreError] = useState("");

  useEffect(() => {
    let active = true;
    void vaultExists().then(
      (value) => { if (active) setExists(value); },
      (reason: unknown) => { if (active) setError(reason instanceof Error ? reason.message : "تعذر قراءة حالة الخزنة"); },
    );
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!key) return;
    const timeout = 5 * 60 * 1000;
    let last = Date.now();
    let timer: number;
    const check = () => {
      window.clearTimeout(timer);
      const remaining = last + timeout - Date.now();
      if (remaining <= 0) {
        onLock();
        notify("قُفلت الخزنة تلقائيًا بعد 5 دقائق من عدم النشاط");
        return false;
      }
      timer = window.setTimeout(check, remaining);
      return true;
    };
    const active = () => { if (check()) last = Date.now(); };
    check();
    window.addEventListener("pointerdown", active);
    window.addEventListener("keydown", active);
    document.addEventListener("visibilitychange", check);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("pointerdown", active);
      window.removeEventListener("keydown", active);
      document.removeEventListener("visibilitychange", check);
    };
  }, [key, notify, onLock]);

  const reloadItems = async (activeKey = key) => {
    if (!activeKey) return;
    const nextItems = await listVaultItems(activeKey);
    setItems(nextItems);
    setPersonalRecords(await loadPersonalRecords(activeKey));
    setSecurityEvents(getSecurityEvents());
    await onStats();
  };

  const handleUnlock = async () => {
    if (busy || exists === null) return;
    setError("");
    if (!exists && password !== confirmation) { setError("عبارتا المرور غير متطابقتين"); return; }
    setBusy(true);
    try {
      const result = await unlockOrCreateVault(password);
      setExists(true);
      setSecurityInfo(getVaultSecurityInfo(result.iterations));
      setPassword("");
      setConfirmation("");
      await reloadItems(result.key);
      setKey(result.key);
      notify(result.created ? "أُنشئت خزنتك المشفرة على هذا الجهاز" : "تم فتح الخزنة بأمان");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "تعذر فتح الخزنة");
    } finally { setBusy(false); }
  };

  const addFiles = async (files: File[]) => {
    if (!key || !files.length) return;
    const tooLarge = files.find((file) => file.size > 15 * 1024 * 1024);
    if (tooLarge) { setError("الحد الحالي 15 م.ب لكل ملف"); return; }
    setBusy(true); setError("");
    try {
      for (const file of files) await addFileToVault(file, key);
      await reloadItems();
      notify("تم تشفير " + files.length + " ملف وحفظه محليًا");
    } catch { setError("تعذر تشفير أحد الملفات على هذا الجهاز"); }
    finally { setBusy(false); }
  };

  const addNote = async () => {
    if (!key || !noteContent.trim()) return;
    setBusy(true);
    try {
      await addNoteToVault(noteTitle, noteContent, key);
      setNoteTitle(""); setNoteContent(""); setNoteOpen(false);
      await reloadItems();
      notify("حُفظت الملاحظة داخل الخزنة");
    } finally { setBusy(false); }
  };

  const addPersonalData = async () => {
    if (!key || !personalLabel.trim() || !personalValue.trim()) return;
    setBusy(true); setError("");
    try {
      const next = await savePersonalRecord({
        category: personalCategory,
        classification: personalClassification,
        label: personalLabel,
        value: personalValue,
      }, key);
      setPersonalRecords(next);
      setPersonalLabel(""); setPersonalValue(""); setPersonalOpen(false);
      setSecurityEvents(getSecurityEvents());
      notify("حُفظت المعلومة داخل حاوية بيانات مشفرة بالكامل");
    } catch (reason) { setError(reason instanceof Error ? reason.message : "تعذر حفظ البيانات الشخصية"); }
    finally { setBusy(false); }
  };

  const deletePersonalData = async (record: PersonalRecord) => {
    if (!key || !window.confirm(`حذف «${record.label}» من المحفظة المشفرة؟`)) return;
    setPersonalRecords(await removePersonalRecord(record.id, key));
    setRevealedRecord(null);
    setSecurityEvents(getSecurityEvents());
    notify("حُذفت المعلومة من المحفظة المشفرة");
  };

  const copyPersonalData = async (record: PersonalRecord) => {
    try {
      await navigator.clipboard.writeText(record.value);
      notify("نُسخت القيمة؛ امسح الحافظة بعد استخدامها على جهاز مشترك");
    } catch { setError("تعذر النسخ؛ يمكنك إظهار القيمة ونسخها يدويًا"); }
  };

  const updatePassword = async () => {
    if (!key) return;
    if (newPassword !== newPasswordConfirmation) { setError("عبارتا المرور الجديدتان غير متطابقتين"); return; }
    if (!window.confirm("سيُعاد تشفير جميع عناصر الخزنة. أنشئ نسخة احتياطية أولًا ولا تغلق الصفحة أثناء العملية.")) return;
    setBusy(true); setError("");
    try {
      const nextKey = await changeVaultPassword(newPassword, key);
      setKey(nextKey);
      setSecurityInfo(getVaultSecurityInfo());
      setNewPassword(""); setNewPasswordConfirmation("");
      await reloadItems(nextKey);
      notify("تغيّرت عبارة المرور وأعيد تشفير جميع البيانات بنجاح");
    } catch (reason) { setError(reason instanceof Error ? reason.message : "تعذر تغيير عبارة المرور"); }
    finally { setBusy(false); }
  };

  const openItem = async (item: VaultItem) => {
    if (!key) return;
    setBusy(true);
    try {
      const result = await decryptVaultItem(item, key);
      if (!result.integrity) { setError("فشل التحقق من سلامة هذا العنصر"); return; }
      if (!await saveFile(new Blob([result.data], { type: item.mime }), item.name)) return;
      notify("تم فك التشفير والتحقق من سلامة الملف");
    } catch { setError("تعذر فك تشفير العنصر"); }
    finally { setBusy(false); }
  };

  const verifyItem = async (item: VaultItem) => {
    if (!key) return;
    setBusy(true);
    try {
      const result = await decryptVaultItem(item, key);
      notify(result.integrity ? "البصمة متطابقة — الملف سليم" : "تحذير: بصمة الملف غير متطابقة");
    } catch { setError("تعذر التحقق من سلامة العنصر"); }
    finally { setBusy(false); }
  };

  const deleteItem = async (item: VaultItem) => {
    if (!key || busy) return;
    if (!window.confirm("حذف «" + item.name + "» نهائيًا من هذا الجهاز؟")) return;
    try {
      await removeVaultItem(item.id, key);
      await reloadItems();
      notify("تم حذف العنصر من الخزنة");
    } catch (reason) { setError(reason instanceof Error ? reason.message : "تعذر حذف العنصر"); }
  };

  const exportBackup = async () => {
    if (!key || busy) return;
    setBusy(true); setError("");
    try {
      const blob = await exportVaultBackup(key);
      if (!await saveFile(blob, "ameen-backup-" + new Date().toISOString().slice(0, 10) + ".ameen")) return;
      localStorage.setItem("haseen.backup.date", new Date().toISOString());
      await onStats();
      setSecurityEvents(getSecurityEvents());
      notify("طُلب تنزيل النسخة الاحتياطية المشفرة");
    } catch (reason) { setError(reason instanceof Error ? reason.message : "تعذر تصدير النسخة"); }
    finally { setBusy(false); }
  };

  const resetRestore = () => {
    setRestoreFile(null);
    setRestorePassword("");
    setRestoreError("");
  };

  const restoreBackup = async () => {
    if (busy || !restoreFile || !restorePassword) return;
    setBusy(true); setRestoreError("");
    try {
      const count = await importVaultBackup(restoreFile, restorePassword);
      onLock();
      setPassword(""); setConfirmation(""); setError("");
      restoreDialog.current?.close();
      await onStats();
      notify("اكتملت الاستعادة (" + count.toLocaleString("ar-SA") + "). افتح الخزنة بعبارة النسخة.");
    } catch (reason) { setRestoreError(reason instanceof Error ? reason.message : "فشلت الاستعادة"); }
    finally { setBusy(false); }
  };

  return (
    <div className="module-view">
      <ModuleHeader eyebrow="السرية • السلامة • التوافر" title="مركز حماية بياناتك الشخصية" description="اختبر تشفير الملفات والملاحظات داخل حاويات محلية، مع تحقق سلامة وتدوير للمفتاح ونسخة قابلة للاستعادة." icon={Vault} badge="تشفير محلي متعدد الطبقات" />
      <input ref={backupInput} type="file" accept=".ameen,.haseen,application/json" hidden onChange={(event) => {
        const file = event.currentTarget.files?.[0];
        event.currentTarget.value = "";
        if (!file) return;
        resetRestore();
        setRestoreFile(file);
        restoreDialog.current?.showModal();
        restoreDialog.current?.querySelector("input")?.focus();
      }} />
      <dialog className="note-modal restore-dialog" ref={restoreDialog} aria-labelledby="restore-heading" onClose={resetRestore} onCancel={(event) => { if (busy) event.preventDefault(); }}>
        <form onSubmit={(event) => { event.preventDefault(); void restoreBackup(); }}>
          <div className="modal-head"><h3 id="restore-heading">استعادة نسخة مشفرة</h3></div>
          <p>تُفحص عبارة المرور والبيانات محليًا قبل اعتماد النسخة. عند اكتمال التحقق، تستبدل النسخة محتوى الخزنة الحالية.</p>
          {restoreFile && <p className="restore-filename"><bdi>{restoreFile.name}</bdi></p>}
          <label htmlFor="restore-passphrase">عبارة المرور الأصلية للنسخة</label>
          <input id="restore-passphrase" type="password" autoComplete="off" value={restorePassword} onChange={(event) => setRestorePassword(event.target.value)} disabled={busy} required />
          {restoreError && <div className="inline-error" role="alert">{restoreError}</div>}
          <div className="modal-actions">
            <button type="button" className="secondary-light" disabled={busy} onClick={() => restoreDialog.current?.close()}>إلغاء</button>
            <button className="primary-button" type="submit" disabled={busy || !restorePassword}>{busy ? "جارٍ التحقق…" : "تحقّق واستعد"}</button>
          </div>
        </form>
      </dialog>

      {!key ? (
        <section className="vault-gate">
          <div className="vault-visual">
            <div className="vault-orbit"><LockKeyhole size={42} /><span /><i /></div>
            <h3>{exists ? "خزنتك مقفلة" : "أنشئ خزنتك الخاصة"}</h3>
            <p>{exists ? "أدخل عبارة المرور لفك مفتاح التشفير داخل هذا الجهاز." : "اختر عبارة طويلة لن يعرفها سواك. لا يستطيع أمين استعادتها إذا نسيتها."}</p>
          </div>
          <div className="vault-form">
            <label>عبارة المرور الرئيسية</label>
            <div className="password-input">
              <KeyRound size={18} />
              <input type={showPassword ? "text" : "password"} value={password} onChange={(event) => setPassword(event.target.value)} placeholder={exists ? "أدخل عبارتك الحالية" : "14 حرفًا على الأقل"} onKeyDown={(event) => event.key === "Enter" && void handleUnlock()} />
              <button onClick={() => setShowPassword((value) => !value)} aria-label={showPassword ? "إخفاء العبارة" : "إظهار العبارة"}>{showPassword ? <EyeOff size={18} /> : <Eye size={18} />}</button>
            </div>
            {!exists && <>
              <label>تأكيد عبارة المرور</label>
              <div className="password-input"><Lock size={18} /><input type={showPassword ? "text" : "password"} value={confirmation} onChange={(event) => setConfirmation(event.target.value)} placeholder="أعد كتابة العبارة" /></div>
            </>}
            {error && <div className="inline-error"><AlertTriangle size={16} />{error}</div>}
            <button className="primary-button wide-button" disabled={busy || exists === null || password.length < (exists ? 10 : 14)} onClick={() => void handleUnlock()}>{busy ? <RefreshCw className="spin" size={18} /> : <LockKeyhole size={18} />}{exists === null ? "التحقق من الخزنة" : exists ? "فتح الخزنة" : "إنشاء الخزنة المشفرة"}</button>
            <button className="secondary-light" disabled={busy} onClick={() => backupInput.current?.click()}><RefreshCw size={16} /> استعادة نسخة احتياطية</button>
            <div className="crypto-facts">
              <span><ShieldCheck size={15} /> AES-GCM 256</span>
              <span><Fingerprint size={15} /> IV فريد 128 بت</span>
              <span><KeyRound size={15} /> PBKDF2 600 ألف</span>
              <span><WifiOff size={15} /> محلي بالكامل</span>
            </div>
          </div>
        </section>
      ) : (
        <>
          <section className="vault-toolbar">
            <div><span className="unlocked-dot" /><p><strong>الخزنة مفتوحة</strong><small>{items.length} عناصر مشفرة على هذا الجهاز</small></p></div>
            <div className="toolbar-actions">
              <input ref={fileInput} type="file" multiple hidden onChange={(event) => void addFiles(Array.from(event.target.files || []))} />
              <button className="tool-button primary-tool" onClick={() => fileInput.current?.click()}><Upload size={17} /> إضافة ملف</button>
              <button className="tool-button" onClick={() => setNoteOpen(true)}><Plus size={17} /> ملاحظة</button>
              <button className="tool-button" disabled={busy} onClick={() => void exportBackup()}><Download size={17} /> نسخة احتياطية</button>
              <button className="tool-button" disabled={busy} onClick={() => backupInput.current?.click()}><RefreshCw size={17} /> استعادة</button>
              <button className="icon-tool" onClick={onLock} aria-label="قفل الخزنة"><Lock size={18} /></button>
            </div>
          </section>

          {error && <div className="inline-error"><AlertTriangle size={16} />{error}<button onClick={() => setError("")}><X size={15} /></button></div>}

          <div className="vault-tabs" role="tablist" aria-label="أقسام الخزنة">
            <button className={vaultTab === "files" ? "active" : ""} onClick={() => setVaultTab("files")}><FileKey2 size={17} /> الملفات والملاحظات <span>{items.length}</span></button>
            <button className={vaultTab === "personal" ? "active" : ""} onClick={() => setVaultTab("personal")}><UserRound size={17} /> البيانات الشخصية <span>{personalRecords.length}</span></button>
            <button className={vaultTab === "security" ? "active" : ""} onClick={() => { setVaultTab("security"); setSecurityEvents(getSecurityEvents()); }}><Settings2 size={17} /> إعدادات الأمان</button>
          </div>

          {vaultTab === "files" && <>
            <section className={dragging ? "vault-dropzone dragging" : "vault-dropzone"} onDragOver={(event) => { event.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={(event) => { event.preventDefault(); setDragging(false); void addFiles(Array.from(event.dataTransfer.files)); }}>
              <Upload size={23} /><div><strong>اسحب ملفاتك هنا لتشفيرها</strong><span>المحتوى واسم الملف ونوعه وبصمته تُشفّر محليًا — الحد 15 م.ب</span></div>
            </section>

            <section className="vault-list">
              <div className="section-heading"><div><span>المحتوى المشفر</span><h3>ملفاتك وملاحظاتك</h3></div><span className="count-pill">{items.length}</span></div>
              {busy && <div className="busy-line"><RefreshCw className="spin" size={17} /> تنفيذ العملية المشفرة…</div>}
              {!items.length ? (
                <div className="empty-state"><FileKey2 size={34} /><h4>الخزنة فارغة</h4><p>أضف أول ملف أو ملاحظة. سيُشفّر المحتوى والبيانات الوصفية قبل الحفظ.</p><button className="secondary-light" onClick={() => fileInput.current?.click()}><Upload size={16} /> اختر ملفًا</button></div>
              ) : (
                <div className="file-grid">
                  {items.map((item) => (
                    <article className="vault-item" key={item.id}>
                      <div className={item.kind === "note" ? "file-type note" : "file-type"}>{item.kind === "note" ? <FileText size={23} /> : <File size={23} />}</div>
                      <div className="vault-item-main"><strong title={item.name}>{item.name}</strong><span>{formatBytes(item.size)} • {new Intl.DateTimeFormat("ar-SA", { day: "numeric", month: "short" }).format(new Date(item.createdAt))}</span><small><Lock size={12} /> محتوى وبيانات وصفية مشفرة</small></div>
                      <div className="item-actions">
                        <button onClick={() => void verifyItem(item)} title="التحقق من السلامة"><FileCheck2 size={17} /></button>
                        <button onClick={() => void openItem(item)} title="فك التشفير والتنزيل"><Download size={17} /></button>
                        <button className="danger-action" onClick={() => void deleteItem(item)} title="حذف"><Trash2 size={17} /></button>
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </section>
          </>}

          {vaultTab === "personal" && <section className="personal-vault">
            <div className="section-heading"><div><span>حاوية منفصلة مشفرة بالكامل</span><h3>محفظة البيانات الشخصية</h3></div><button className="secondary-light" onClick={() => setPersonalOpen((value) => !value)}><Plus size={16} /> إضافة معلومة</button></div>
            <div className="personal-warning"><ShieldAlert size={17} /><p>النسخة العامة للتجربة ببيانات وهمية فقط. لا تدخل هوية فعلية أو معلومات صحية أو أرقام بطاقات أو CVV أو OTP أو كلمات مرور جارية. الاستخدام الحقيقي يحتاج نسخة مخصصة غير عامة ومراجعة مستقلة.</p></div>

            {personalOpen && <div className="personal-form">
              <label>الفئة<select value={personalCategory} onChange={(event) => setPersonalCategory(event.target.value as PersonalRecord["category"])}><option>هوية</option><option>تواصل</option><option>استرداد</option><option>أخرى</option></select></label>
              <label>التصنيف<select value={personalClassification} onChange={(event) => setPersonalClassification(event.target.value as PersonalRecord["classification"])}><option>شخصي</option><option>سري</option><option>شديد السرية</option></select></label>
              <label className="wide-field">اسم المعلومة<input value={personalLabel} onChange={(event) => setPersonalLabel(event.target.value)} placeholder="مثال: رقم الهوية أو آيبان الحساب" /></label>
              <label className="wide-field">القيمة<textarea value={personalValue} onChange={(event) => setPersonalValue(event.target.value)} rows={4} placeholder="تُشفّر القيمة قبل حفظها ولا تظهر وهي مقفلة" /></label>
              <div className="personal-form-actions"><button className="secondary-light" onClick={() => setPersonalOpen(false)}>إلغاء</button><button className="primary-button" disabled={!personalLabel.trim() || !personalValue.trim() || busy} onClick={() => void addPersonalData()}><Save size={16} /> تشفير وحفظ</button></div>
            </div>}

            {!personalRecords.length ? <div className="empty-state personal-empty"><UserRound size={34} /><h4>لا توجد بيانات شخصية محفوظة</h4><p>كل السجلات في هذا القسم تُجمع داخل حاوية AES-GCM مشفرة واحدة، بما في ذلك الاسم والفئة والقيمة.</p></div> : <div className="personal-grid">
              {personalRecords.map((record) => (
                <article className="personal-card" key={record.id}>
                  <div className="personal-card-head"><span>{record.category === "مالي" ? <CreditCard size={19} /> : record.category === "صحي" ? <HeartPulse size={19} /> : <UserRound size={19} />}</span><div><small>{record.category} • {record.classification}</small><strong>{record.label}</strong></div></div>
                  <p className={revealedRecord === record.id ? "revealed" : "masked"} dir="auto">{revealedRecord === record.id ? record.value : maskProtectedValue(record.value)}</p>
                  <div className="personal-card-actions"><button onClick={() => setRevealedRecord((value) => value === record.id ? null : record.id)}>{revealedRecord === record.id ? <EyeOff size={15} /> : <Eye size={15} />}{revealedRecord === record.id ? "إخفاء" : "إظهار"}</button><button onClick={() => void copyPersonalData(record)}><ClipboardCopy size={15} /> نسخ</button><button className="danger-action" onClick={() => void deletePersonalData(record)}><Trash2 size={15} /> حذف</button></div>
                </article>
              ))}
            </div>}
          </section>}

          {vaultTab === "security" && <section className="vault-security">
            <div className="security-summary-grid">
              <article><ShieldCheck size={22} /><span><small>تشفير المحتوى</small><strong>{securityInfo.algorithm}</strong><em>وسم توثيق 128 بت</em></span></article>
              <article><Fingerprint size={22} /><span><small>اشتقاق المفتاح</small><strong>{securityInfo.iterations.toLocaleString("ar-SA")} دورة</strong><em>PBKDF2-HMAC-SHA-256</em></span></article>
              <article><LockKeyhole size={22} /><span><small>القفل التلقائي</small><strong>5 دقائق</strong><em>والمفتاح في الذاكرة فقط</em></span></article>
              <article><WifiOff size={22} /><span><small>مكان المعالجة</small><strong>هذا الجهاز</strong><em>لا مزامنة سحابية افتراضيًا</em></span></article>
            </div>

            {securityInfo.iterations < securityInfo.targetIterations && <div className="upgrade-notice"><AlertTriangle size={18} /><div><strong>خزنة قديمة بإعداد اشتقاق سابق</strong><p>غيّر عبارة المرور أدناه لترقية كل العناصر إلى 600,000 دورة وتشفير بياناتها الوصفية.</p></div></div>}

            <div className="security-settings-grid">
              <div className="password-change-card"><div className="section-heading"><div><span>تدوير المفتاح</span><h3>تغيير عبارة المرور</h3></div><KeyRound size={20} /></div><p>يعيد أمين تشفير الملفات والملاحظات ومحفظة البيانات بمفتاح جديد. أنشئ نسخة احتياطية قبل البدء.</p><label>العبارة الجديدة<input type="password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} placeholder="14 حرفًا على الأقل" /></label><label>تأكيد العبارة<input type="password" value={newPasswordConfirmation} onChange={(event) => setNewPasswordConfirmation(event.target.value)} placeholder="أعد كتابة العبارة" /></label><button className="primary-button wide-button" disabled={busy || newPassword.length < 14 || !newPasswordConfirmation} onClick={() => void updatePassword()}>{busy ? <RefreshCw className="spin" size={17} /> : <KeyRound size={17} />} إعادة التشفير وتغيير العبارة</button></div>

              <div className="audit-card"><div className="section-heading"><div><span>دون تسجيل المحتوى</span><h3>السجل الأمني المحلي</h3></div><button onClick={() => { clearSecurityEvents(); setSecurityEvents([]); }}><Trash2 size={15} /> مسح</button></div><p className="audit-note">يسجل نوع العملية ووقتها فقط؛ لا يسجل أسماء الملفات أو قيم البيانات.</p>{!securityEvents.length ? <div className="audit-empty"><History size={25} /> لا توجد أحداث مسجلة</div> : <div className="audit-list">{securityEvents.slice(0, 12).map((event) => <article key={event.id}><span><History size={14} /></span><div><strong>{event.action}</strong><p>{event.detail}</p></div><time>{new Intl.DateTimeFormat("ar-SA", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }).format(new Date(event.createdAt))}</time></article>)}</div>}</div>
            </div>
          </section>}
        </>
      )}

      {noteOpen && (
        <div className="modal-backdrop" role="presentation" onMouseDown={() => setNoteOpen(false)}>
          <section className="note-modal" role="dialog" aria-modal="true" aria-label="إضافة ملاحظة آمنة" onMouseDown={(event) => event.stopPropagation()}>
            <div className="modal-head"><div><span>ملاحظة مشفرة</span><h3>أضف معلومة حساسة</h3></div><button onClick={() => setNoteOpen(false)} aria-label="إغلاق"><X size={20} /></button></div>
            <label>اسم الملاحظة</label><input value={noteTitle} onChange={(event) => setNoteTitle(event.target.value)} placeholder="مثال: رموز الاستعادة" />
            <label>المحتوى</label><textarea value={noteContent} onChange={(event) => setNoteContent(event.target.value)} placeholder="سيُشفّر هذا النص قبل حفظه…" rows={6} />
            <div className="modal-note"><LockKeyhole size={15} /> لن يظهر النص في قائمة الخزنة.</div>
            <button className="primary-button wide-button" disabled={!noteContent.trim() || busy} onClick={() => void addNote()}><Lock size={17} /> تشفير وحفظ</button>
          </section>
        </div>
      )}
    </div>
  );
}

function RiskFindingRows({ findings }: { findings: ScanFinding[] }) {
  if (!findings.length) return <div className="no-reasons"><CheckCircle2 size={19} /> لم تظهر مؤشرات ساكنة واضحة في حدود هذا الفحص.</div>;
  return (
    <div className="reason-list">
      {findings.map((finding) => (
        <article key={`${finding.title}-${finding.detail}`} className={finding.severity}>
          <span /><div><strong>{finding.title}</strong><p>{finding.detail}</p></div>
        </article>
      ))}
    </div>
  );
}

function FileScanModule() {
  const [file, setFile] = useState<File | null>(null);
  const [report, setReport] = useState<FileScanReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  const chooseFile = (next?: File) => {
    if (!next) return;
    setFile(next);
    setReport(null);
    setError("");
  };

  const runScan = async () => {
    if (!file) return;
    setBusy(true); setError(""); setReport(null);
    try { setReport(await scanFile(file)); }
    catch (reason) { setError(reason instanceof Error ? reason.message : "تعذر فحص الملف على هذا الجهاز"); }
    finally { setBusy(false); }
  };

  return (
    <div className="module-view">
      <ModuleHeader eyebrow="ECC 2-3 • حماية الأنظمة والأجهزة" title="افحص الملف قبل أن تفتحه" description="فحص ساكن محلي للبصمة والنوع الحقيقي والامتداد والماكرو وخصائص PDF والأرشيفات، دون رفع الملف إلى خادم." icon={FileSearch} badge="الفحص داخل الجهاز" />

      <section className="scope-notice">
        <Info size={19} />
        <div><strong>أنت تختار ما يُفحص</strong><p>لا يسمح المتصفح لأمين بمسح جهازك سرًا. اختر ملفًا بنفسك؛ الأداة استدلالية وليست بديلًا لمكافح فيروسات أو EDR محدث.</p></div>
      </section>

      <section className="tool-layout">
        <div className="tool-workspace">
          <div className="section-heading"><div><span>فحص محلي متعدد المؤشرات</span><h3>اختر ملفًا من جهازك</h3></div><span className="local-chip"><WifiOff size={14} /> لا يُرفع الملف</span></div>
          <input ref={inputRef} type="file" hidden onChange={(event) => chooseFile(event.target.files?.[0])} />
          <button
            className={dragging ? "file-scan-drop dragging" : "file-scan-drop"}
            onClick={() => inputRef.current?.click()}
            onDragOver={(event) => { event.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={(event) => { event.preventDefault(); setDragging(false); chooseFile(event.dataTransfer.files?.[0]); }}
          >
            <span><HardDrive size={31} /></span>
            <strong>{file ? file.name : "اسحب ملفًا هنا أو اضغط للاختيار"}</strong>
            <small>{file ? `${formatBytes(file.size)} • ${file.type || "نوع غير معلن"}` : "حتى 25 م.ب — ملف واحد في كل تقرير"}</small>
          </button>

          <div className="capability-grid">
            <span><Fingerprint size={16} /><b>SHA-256</b><small>بصمة سلامة</small></span>
            <span><FileCheck2 size={16} /><b>Magic bytes</b><small>النوع الحقيقي</small></span>
            <span><FileArchive size={16} /><b>ZIP / Office</b><small>ماكرو ومحتوى</small></span>
            <span><ShieldAlert size={16} /><b>PDF / Scripts</b><small>إجراءات نشطة</small></span>
          </div>
          {error && <div className="inline-error"><AlertTriangle size={16} />{error}</div>}
          <button className="primary-button scan-button" disabled={!file || busy} onClick={() => void runScan()}>{busy ? <RefreshCw className="spin" size={18} /> : <FileSearch size={18} />} {busy ? "يُحسب التقرير محليًا…" : "ابدأ فحص الملف"}</button>
        </div>

        <aside className="result-card file-result">
          <span className="result-kicker">تقرير الملف</span>
          {!report ? (
            <div className="result-placeholder"><FileSearch size={40} /><h3>بانتظار ملف</h3><p>سيظهر النوع الحقيقي والبصمة ودرجة الخطورة والأدلة التي أدت إلى النتيجة.</p></div>
          ) : (
            <>
              <div className={`verdict-card ${report.score >= 60 ? "danger" : report.score >= 20 ? "warning" : "safe"}`}>
                <div><span>مؤشر الخطورة</span><strong>{report.score}</strong><small>/100</small></div>
                <p>{report.score >= 60 ? <ShieldAlert size={18} /> : <ShieldCheck size={18} />}{report.verdict}</p>
              </div>
              <div className="file-facts">
                <span><small>النوع المكتشف</small><strong>{report.detectedType}</strong></span>
                <span><small>الامتداد</small><strong dir="ltr">.{report.extension}</strong></span>
                <span><small>الحجم</small><strong>{formatBytes(report.size)}</strong></span>
                <span><small>العشوائية</small><strong dir="ltr">{report.entropy} / 8</strong></span>
              </div>
              <div className="hash-box"><span>بصمة SHA-256</span><code>{report.hash}</code></div>
              <div className="analysis-section"><div className="analysis-title"><ListChecks size={17} /><strong>المؤشرات المكتشفة</strong><span>{report.findings.length}</span></div><RiskFindingRows findings={report.findings} /></div>
              {report.archiveEntries.length > 0 && <div className="analysis-section"><div className="analysis-title"><FileArchive size={17} /><strong>عينة محتوى الأرشيف</strong><span>{report.archiveEntries.length}</span></div><div className="archive-list">{report.archiveEntries.map((entry) => <code key={entry}>{entry}</code>)}</div></div>}
              <p className="source-note">هذه نتيجة ساكنة استدلالية: لا تشغّل الملف ولا تقارنه بتواقيع برمجيات خبيثة سحابية.</p>
            </>
          )}
        </aside>
      </section>
    </div>
  );
}

function authLabel(status: AuthStatus) {
  const labels: Record<AuthStatus, string> = { pass: "نجح", fail: "فشل", softfail: "فشل جزئي", neutral: "محايد", none: "غير مفعّل", unknown: "غير متاح", error: "خطأ" };
  return labels[status];
}

function AuthBadge({ name, status }: { name: string; status: AuthStatus }) {
  const tone = status === "pass" ? "pass" : status === "fail" || status === "softfail" || status === "error" ? "fail" : "unknown";
  return <span className={`auth-badge ${tone}`}><b>{name}</b><small>{authLabel(status)}</small></span>;
}

function EmailScanModule() {
  const [raw, setRaw] = useState("");
  const [report, setReport] = useState<EmailScanReport | null>(null);
  const [error, setError] = useState("");
  const fileRef = useRef<HTMLInputElement>(null);
  const sample = `From: "خدمة العملاء" <alerts@secure-bank.example>\nReply-To: support@account-check.example\nReturn-Path: <mailer@account-check.example>\nSubject: عاجل: سيتم تعليق حسابك خلال 24 ساعة\nDate: Fri, 7 Aug 2026 10:20:00 +0300\nAuthentication-Results: mx.example; spf=fail; dkim=none; dmarc=fail\nMIME-Version: 1.0\nContent-Type: text/html; charset=UTF-8\n\n<p>حدّث كلمة المرور ورمز التحقق فورًا عبر:</p>\n<a href="http://secure-bank-login.example/verify">تأكيد الحساب</a>`;

  const loadEml = async (file?: File) => {
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) { setError("الحد الحالي لملف البريد 5 م.ب"); return; }
    try { setRaw(await file.text()); setReport(null); setError(""); }
    catch { setError("تعذر قراءة ملف البريد على هذا الجهاز"); }
  };

  const run = () => {
    if (!raw.trim()) return;
    setError("");
    try { setReport(analyzeEmail(raw)); }
    catch { setError("تعذر تحليل صيغة الرسالة؛ جرّب لصق المصدر الكامل أو ملف .eml"); }
  };

  return (
    <div className="module-view">
      <ModuleHeader eyebrow="ECC 2-4 • حماية البريد الإلكتروني" title="هل هذا البريد محتال؟ افحص الدليل" description="حلّل المصدر الكامل للرسالة: هوية المرسل، مسار الرد، SPF وDKIM وDMARC، اللغة والروابط وأسماء المرفقات." icon={MailWarning} badge="تحليل .eml محلي" />
      <section className="scope-notice amber-notice"><CircleHelp size={19} /><div><strong>لا توجد نتيجة مضمونة 100%</strong><p>نجاح المصادقة لا يجعل البريد آمنًا وحده، وفشلها لا يثبت الاحتيال دائمًا. أمين يجمع الإشارات ويعرض أسباب الحكم لتتحقق منها.</p></div></section>
      <section className="analyzer-grid">
        <div className="tool-workspace analyzer-input">
          <div className="section-heading"><div><span>المصدر الكامل أو ملف EML</span><h3>أدخل البريد للتحليل</h3></div><span className="local-chip"><WifiOff size={14} /> المحتوى محلي</span></div>
          <input ref={fileRef} type="file" accept=".eml,message/rfc822,text/plain" hidden onChange={(event) => void loadEml(event.target.files?.[0])} />
          <div className="sample-row"><button onClick={() => fileRef.current?.click()}><Upload size={14} /> رفع ملف .eml</button><button onClick={() => { setRaw(sample); setReport(null); }}>تحميل مثال احتيالي</button></div>
          <textarea className="scan-textarea email-raw" dir="ltr" value={raw} onChange={(event) => { setRaw(event.target.value); setReport(null); }} placeholder="الصق هنا View original / Show source بما يشمل From وAuthentication-Results…" rows={15} />
          <div className="textarea-footer"><span>{raw.length.toLocaleString("ar-SA")} حرف</span><button onClick={() => { setRaw(""); setReport(null); }}><Trash2 size={14} /> مسح</button></div>
          {error && <div className="inline-error"><AlertTriangle size={16} />{error}</div>}
          <button className="primary-button scan-button" disabled={!raw.trim()} onClick={run}><MailWarning size={18} /> فحص البريد الكامل</button>
        </div>

        <aside className="analysis-result email-result">
          {!report ? (
            <div className="analysis-empty"><div className="radar-visual"><MailWarning size={38} /><span /><i /></div><h3>جاهز لفحص البريد</h3><p>أفضل نتيجة تتطلب المصدر الكامل للرسالة، وليس لقطة شاشة أو النص الظاهر فقط.</p></div>
          ) : (
            <>
              <div className={`verdict-card ${report.score >= 60 ? "danger" : report.score >= 22 ? "warning" : "safe"}`}>
                <div><span>مؤشر الخطورة</span><strong>{report.score}</strong><small>/100</small></div>
                <p><ShieldAlert size={18} />{report.verdict}</p>
              </div>
              <div className="email-meta">
                <span><small>الموضوع</small><strong>{report.subject}</strong></span>
                <span><small>From</small><code>{report.from}</code></span>
                <span><small>Reply-To</small><code>{report.replyTo}</code></span>
                <span><small>Return-Path</small><code>{report.returnPath}</code></span>
              </div>
              <p className="muted-copy">حالة المصادقة كما تظهر في الترويسات المرفقة. اعتمد على نتائج مزوّد بريدك للتحقق المستقل.</p>
              <div className="auth-row"><AuthBadge name="SPF" status={report.auth.spf} /><AuthBadge name="DKIM" status={report.auth.dkim} /><AuthBadge name="DMARC" status={report.auth.dmarc} /></div>
              <div className="analysis-section"><div className="analysis-title"><ListChecks size={17} /><strong>أسباب النتيجة</strong><span>{report.findings.length}</span></div><RiskFindingRows findings={report.findings} /></div>
              <div className="email-artifacts">
                <div><span><Link2 size={15} /> الروابط ({report.links.length})</span>{report.links.length ? report.links.map((link) => <code key={link}>{link}</code>) : <small>لا يوجد رابط مكتمل</small>}</div>
                <div><span><FileArchive size={15} /> المرفقات ({report.attachments.length})</span>{report.attachments.length ? report.attachments.map((name) => <code key={name}>{name}</code>) : <small>لا يظهر اسم مرفق</small>}</div>
              </div>
              <div className="safe-next"><ShieldCheck size={18} /><div><strong>القرار الآمن</strong><p>تحقق عبر تطبيق الجهة أو رقم منشور رسميًا، ولا تستخدم رابط الرسالة أو بيانات الاتصال الموجودة فيها.</p></div></div>
            </>
          )}
        </aside>
      </section>
    </div>
  );
}

function ExposureModule() {
  const [tab, setTab] = useState<"password" | "text">("password");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [pwnedCount, setPwnedCount] = useState<number | null>(null);
  const [checking, setChecking] = useState(false);
  const [allowExternalCheck, setAllowExternalCheck] = useState(false);
  const [checkError, setCheckError] = useState("");
  const [sensitiveText, setSensitiveText] = useState("");
  const [scanResult, setScanResult] = useState<{ score: number; findings: SensitiveFinding[] } | null>(null);
  const report = useMemo(() => analyzePassword(password), [password]);

  const checkPassword = async () => {
    if (!allowExternalCheck || checking || password.length < 4) return;
    setChecking(true); setCheckError(""); setPwnedCount(null);
    try { setPwnedCount(await checkPwnedPassword(password)); }
    catch (reason) { setCheckError(reason instanceof Error ? reason.message : "تعذر الوصول إلى خدمة الفحص الآن. ما زال تحليل القوة المحلي يعمل."); }
    finally { setChecking(false); }
  };

  const scanText = () => setScanResult(scanSensitiveText(sensitiveText));
  const createPassword = () => {
    setPassword(generateSecurePassword());
    setPwnedCount(null);
    setShowPassword(true);
  };
  const copyPassword = async () => {
    if (!password) return;
    try { await navigator.clipboard.writeText(password); }
    catch { setCheckError("تعذر النسخ تلقائيًا؛ انسخها من الحقل يدويًا"); }
  };

  return (
    <div className="module-view">
      <ModuleHeader eyebrow="فحص وقائي قبل المشاركة" title="اعرف ما قد يكون مكشوفًا" description="اختبر كلمة المرور بطريقة تحفظ خصوصيتها، أو افحص نصًا لاكتشاف بيانات حساسة قبل إرساله." icon={ScanSearch} badge="الفحص المحلي افتراضيًا" />
      <div className="segmented-tabs" role="tablist">
        <button className={tab === "password" ? "active" : ""} onClick={() => setTab("password")}><KeyRound size={17} /> كلمة المرور</button>
        <button className={tab === "text" ? "active" : ""} onClick={() => setTab("text")}><FileText size={17} /> البيانات الحساسة</button>
      </div>

      {tab === "password" ? (
        <section className="tool-layout">
          <div className="tool-workspace">
            <div className="section-heading"><div><span>اختبار آمن</span><h3>قوة كلمة المرور وتاريخ تسربها</h3></div><span className="local-chip"><WifiOff size={14} /> التحليل على جهازك</span></div>
            <label className="field-label">أدخل كلمة المرور للفحص</label>
            <div className="large-password-input">
              <KeyRound size={20} /><input type={showPassword ? "text" : "password"} value={password} disabled={checking} onChange={(event) => { setPassword(event.target.value); setPwnedCount(null); setAllowExternalCheck(false); }} placeholder="لن نحفظها أو نرسلها كاملة" />
              <button onClick={() => setShowPassword((value) => !value)} aria-label={showPassword ? "إخفاء" : "إظهار"}>{showPassword ? <EyeOff size={19} /> : <Eye size={19} />}</button>
            </div>

            <div className="password-meter"><i className={report.color} style={{ width: report.score + "%" }} /></div>
            <div className="password-summary"><strong className={report.color}>{report.label}</strong><span>{report.score}/100</span></div>

            <div className="criteria-grid">
              <Criterion ok={password.length >= 14} label="14 حرفًا أو أكثر" />
              <Criterion ok={/[A-Z]/.test(password) && /[a-z]/.test(password)} label="أحرف متنوعة" />
              <Criterion ok={/\d/.test(password)} label="تحتوي رقمًا" />
              <Criterion ok={/[^A-Za-z0-9]/.test(password)} label="تحتوي رمزًا" />
            </div>

            <div className="password-action-row"><button className="secondary-light" disabled={checking} onClick={() => { createPassword(); setAllowExternalCheck(false); }}><Sparkles size={16} /> إنشاء كلمة قوية</button><button className="secondary-light" disabled={!password} onClick={() => void copyPassword()}><ClipboardCopy size={16} /> نسخ</button></div>
            <label className="external-check-consent"><input type="checkbox" checked={allowExternalCheck} disabled={checking} onChange={(event) => setAllowExternalCheck(event.target.checked)} /> أوافق على الاتصال بخدمة Pwned Passwords لهذا الفحص</label>
            <button className="primary-button scan-button" disabled={password.length < 4 || checking || !allowExternalCheck} onClick={() => void checkPassword()}>{checking ? <RefreshCw className="spin" size={18} /> : <ScanSearch size={18} />} افحص سجل التسرب</button>
            <p className="kanon-note"><ShieldCheck size={15} /> يُرسل أول 5 رموز فقط من بصمة SHA-1 وفق أسلوب k-Anonymity؛ لا تغادر كلمة المرور جهازك.</p>
            {checkError && <div className="inline-error"><AlertTriangle size={16} />{checkError}</div>}
          </div>

          <aside className="result-card">
            <span className="result-kicker">نتيجة الفحص</span>
            {pwnedCount === null ? (
              <div className="result-placeholder"><Shield size={38} /><h3>بانتظار الفحص</h3><p>أكمل الاختبار لمعرفة إن ظهرت كلمة المرور ضمن قواعد بيانات تسرب معروفة.</p></div>
            ) : pwnedCount > 0 ? (
              <div className="breach-result danger"><ShieldAlert size={42} /><span>مسرّبة سابقًا</span><strong>{pwnedCount.toLocaleString("ar-SA")}</strong><p>ظهرت هذه الكلمة بهذا العدد في بيانات تسرب. غيّرها فورًا في كل حساب يستخدمها.</p></div>
            ) : (
              <div className="breach-result safe"><ShieldCheck size={42} /><span>لم نجدها</span><strong>0</strong><p>لم تظهر في قاعدة البيانات المفحوصة، لكن اجعلها قوية وفريدة واستخدم المصادقة متعددة العوامل.</p></div>
            )}
            <div className="crack-estimate"><Gauge size={18} /><div><span>تقدير تقريبي لمقاومة التخمين</span><strong>{report.crackTime}</strong></div></div>
            <div className="suggestions"><span>تحسينات مقترحة</span>{report.suggestions.map((suggestion) => <p key={suggestion}><Check size={14} />{suggestion}</p>)}</div>
            <small className="source-note">بيانات التسرب: Pwned Passwords من Have I Been Pwned.</small>
          </aside>
        </section>
      ) : (
        <section className="tool-layout">
          <div className="tool-workspace">
            <div className="section-heading"><div><span>ماسح المشاركة الآمنة</span><h3>افحص نصًا قبل إرساله أو نشره</h3></div><span className="local-chip"><WifiOff size={14} /> لا يغادر جهازك</span></div>
            <label className="field-label">الصق الرسالة أو النص</label>
            <textarea className="scan-textarea" value={sensitiveText} onChange={(event) => { setSensitiveText(event.target.value); setScanResult(null); }} placeholder="مثال: سأرسل لك بيانات الحساب ورقم التواصل…" rows={10} />
            <div className="textarea-footer"><span>{sensitiveText.length.toLocaleString("ar-SA")} حرف</span><button onClick={() => { setSensitiveText(""); setScanResult(null); }}><Trash2 size={14} /> مسح</button></div>
            <button className="primary-button scan-button" disabled={!sensitiveText.trim()} onClick={scanText}><ScanSearch size={18} /> اكتشف المعلومات الحساسة</button>
          </div>

          <aside className="result-card">
            <span className="result-kicker">تقرير التعرض</span>
            {!scanResult ? (
              <div className="result-placeholder"><FileCheck2 size={38} /><h3>جاهز للفحص</h3><p>سنبحث عن البريد، الجوال، الهوية المحتملة، الآيبان، البطاقات، الرموز وكلمات المرور المكتوبة.</p></div>
            ) : !scanResult.findings.length ? (
              <div className="breach-result safe"><ShieldCheck size={42} /><span>لا توجد مؤشرات واضحة</span><strong>0</strong><p>لم يكتشف الماسح أنماطًا حساسة، لكن راجع معنى النص وسياق المشاركة يدويًا.</p></div>
            ) : (
              <>
                <div className={scanResult.score >= 50 ? "risk-score high" : "risk-score medium"}><span>درجة التعرض</span><strong>{scanResult.score}</strong><small>/100</small></div>
                <div className="finding-list">{scanResult.findings.map((finding) => <Finding key={finding.type} finding={finding} />)}</div>
              </>
            )}
          </aside>
        </section>
      )}
    </div>
  );
}

function Criterion({ ok, label }: { ok: boolean; label: string }) {
  return <div className={ok ? "criterion ok" : "criterion"}><span>{ok ? <Check size={14} /> : "—"}</span>{label}</div>;
}

function Finding({ finding }: { finding: SensitiveFinding }) {
  return <article className="finding"><div><span className={"severity " + (finding.severity === "مرتفع" ? "high" : finding.severity === "متوسط" ? "medium" : "low")}>{finding.severity}</span><strong>{finding.type}</strong><small>{finding.count} نتيجة • {finding.sample}</small></div><p>{finding.advice}</p></article>;
}

function AnalyzerModule() {
  const [input, setInput] = useState("");
  const [report, setReport] = useState<ThreatReport | null>(null);
  const samples = [
    { label: "رسالة بنكية", value: "عاجل: سيتم إيقاف حسابك خلال 24 ساعة. حدّث بيانات الدخول ورمز التحقق عبر http://secure-bank-login.example/verify" },
    { label: "جائزة مزيفة", value: "تهانينا! ربحت جائزة مالية. اضغط الرابط المختصر bit.ly/example وأدخل رقم البطاقة لاستلام المكافأة." },
    { label: "رسالة طبيعية", value: "مرحبًا، موعد الاجتماع غدًا الساعة العاشرة. هذا رابط الموقع الرسمي https://www.example.com" },
  ];
  const run = () => setReport(analyzeThreat(input));

  return (
    <div className="module-view">
      <ModuleHeader eyebrow="كشف مؤشرات الهندسة الاجتماعية" title="حلّل الرسالة قبل أن تثق بها" description="يفكك أمين أسلوب الرسالة وبنية الروابط، ثم يشرح سبب الاشتباه بدل إعطائك حكمًا غامضًا." icon={MessageSquareWarning} badge="تحليل محلي" />
      <section className="analyzer-grid">
        <div className="tool-workspace analyzer-input">
          <div className="section-heading"><div><span>النص محل الفحص</span><h3>الصق رسالة أو رابطًا</h3></div><span className="local-chip"><WifiOff size={14} /> لا إرسال للخارج</span></div>
          <div className="sample-row"><span>أمثلة:</span>{samples.map((sample) => <button key={sample.label} onClick={() => { setInput(sample.value); setReport(null); }}>{sample.label}</button>)}</div>
          <textarea className="scan-textarea tall" value={input} onChange={(event) => { setInput(event.target.value); setReport(null); }} placeholder="الصق هنا رسالة SMS أو واتساب أو بريدًا أو رابطًا مشكوكًا فيه…" rows={13} />
          <div className="textarea-footer"><span>{input.length.toLocaleString("ar-SA")} حرف</span><button onClick={() => { setInput(""); setReport(null); }}><Trash2 size={14} /> مسح</button></div>
          <button className="primary-button scan-button" disabled={!input.trim()} onClick={run}><ShieldAlert size={18} /> تحليل مؤشرات الاحتيال</button>
          <div className="analysis-disclaimer"><CircleHelp size={16} /><p>الأداة تقدّر المؤشرات ولا تضمن سلامة أي رسالة. عند الشك، افتح تطبيق الجهة أو اكتب عنوانها بنفسك ولا تستخدم الرابط الوارد.</p></div>
        </div>

        <aside className="analysis-result">
          {!report ? (
            <div className="analysis-empty"><div className="radar-visual"><ScanSearch size={38} /><span /><i /></div><h3>جاهز للتحليل</h3><p>سنفحص الاستعجال، طلب الأسرار، التهديد، الإغراء، الروابط المختصرة، HTTP، النطاقات المموهة وغيرها.</p></div>
          ) : (
            <>
              <div className={"verdict-card " + (report.score >= 58 ? "danger" : report.score >= 25 ? "warning" : "safe")}>
                <div><span>مؤشر الخطورة</span><strong>{report.score}</strong><small>/100</small></div>
                <p><ShieldAlert size={18} />{report.verdict}</p>
              </div>
              <div className="analysis-section"><div className="analysis-title"><ListChecks size={17} /><strong>لماذا ظهرت هذه النتيجة؟</strong><span>{report.reasons.length}</span></div>
                {!report.reasons.length ? <div className="no-reasons"><CheckCircle2 size={19} /> لم تظهر مؤشرات تقنية واضحة، لكن تحقق من هوية المرسل والسياق.</div> :
                  <div className="reason-list">{report.reasons.map((reason) => <article key={reason.title} className={reason.severity}><span /><div><strong>{reason.title}</strong><p>{reason.detail}</p></div></article>)}</div>}
              </div>
              <div className="analysis-section"><div className="analysis-title"><Link2 size={17} /><strong>الروابط المكتشفة</strong><span>{report.links.length}</span></div>
                {report.links.length ? <div className="detected-links">{report.links.map((link) => <code key={link}>{link}</code>)}</div> : <p className="muted-copy">لم يُكتشف رابط مكتمل في النص.</p>}
              </div>
              <div className="safe-next"><ShieldCheck size={18} /><div><strong>التصرف الأكثر أمانًا</strong><p>تواصل مع الجهة عبر رقم أو تطبيق موثوق، ولا تشارك رمز تحقق أو كلمة مرور.</p></div></div>
            </>
          )}
        </aside>
      </section>
    </div>
  );
}

type ControlStatus = "available" | "partial" | "organizational";

const ncaControlRows: { control: string; title: string; capability: string; status: ControlStatus; note: string }[] = [
  { control: "ECC 1-10 / 1.10.3", title: "التوعية والتدريب", capability: "مركز وعي واختبار عملي للتصيد والتصفح والأجهزة وكلمات المرور والنسخ الاحتياطي.", status: "available", note: "المنصة توفر مادة فردية؛ البرنامج المؤسسي يحتاج خطة وفئات مستهدفة وقياسًا دوريًا." },
  { control: "ECC 2-3 / 2.3.3.1", title: "حماية الأنظمة ومرافق المعالجة", capability: "فحص ساكن محلي للملفات: النوع الحقيقي، الامتداد، الماكرو، PDF والأرشيفات.", status: "partial", note: "ليس محرك مكافحة برمجيات خبيثة بتواقيع محدثة ولا EDR على مستوى الجهاز." },
  { control: "ECC 2-4 / 2.4.3.1 و2.4.3.5", title: "حماية البريد الإلكتروني", capability: "تحليل الرسالة والترويسات ونتائج SPF وDKIM وDMARC والروابط والمرفقات.", status: "partial", note: "يحلل رسالة يختارها المستخدم؛ لا يعمل كبوابة بريد مؤسسية ولا يتحقق من DNS مباشرة." },
  { control: "ECC 2-7 + DCC 1:2022", title: "حماية البيانات والمعلومات", capability: "خزنة محلية ومحفظة شخصية مشفرة وتصنيف للبيانات وفحص معلومات حساسة قبل المشاركة.", status: "available", note: "التصنيف المؤسسي، سياسات الاحتفاظ، DLP المركزي وموافقات الوصول تقع خارج نطاق النسخة الفردية." },
  { control: "ECC 2-8 / 2.8.3.2 و2.8.3.3", title: "التشفير وإدارة المفاتيح", capability: "AES-GCM 256 بوسم 128 بت، IV فريد 128 بت، PBKDF2 بـ600 ألف دورة، تشفير للبيانات الوصفية وتدوير لعبارة المرور.", status: "partial", note: "قدرات قوية داخل المتصفح، لكنها لا تمثل وحدة تشفير عتادية أو نظام KMS مؤسسيًا معتمدًا." },
  { control: "ECC 2-9 / 2.9.3.1—2.9.3.3", title: "النسخ الاحتياطي والاستعادة", capability: "تصدير نسخة مشفرة واستعادتها بعبارة المرور الأصلية مع الحفاظ على بصمة السلامة.", status: "partial", note: "الاختبار والجدولة والنسخ المتعددة مسؤولية المستخدم في هذه النسخة." },
  { control: "ECC 2-10 / 2.10.3", title: "إدارة الثغرات", capability: "مؤشرات فنية تساعد على اكتشاف ملفات وروابط عالية الخطورة وترتيبها.", status: "organizational", note: "لا يستبدل ماسح ثغرات للأصول أو دورة تصنيف ومعالجة ومتابعة مؤسسية." },
  { control: "ECC 2-12 و2-13", title: "السجلات والحوادث والتهديدات", capability: "تقارير فورية قابلة للمراجعة داخل الجلسة مع توصية بالتصرف الآمن.", status: "organizational", note: "التجميع المركزي للسجلات، SIEM، مركز العمليات وخطة الاستجابة تتطلب بنية مؤسسية." },
];

function ComplianceModule() {
  const statusLabel: Record<ControlStatus, string> = { available: "قدرة موجودة", partial: "مواءمة جزئية", organizational: "يتطلب حلًا مؤسسيًا" };
  return (
    <div className="module-view">
      <ModuleHeader eyebrow="مرجع تنفيذي شفاف" title="مركز مواءمة الضوابط السيبرانية" description="يربط قدرات أمين بضوابط الهيئة الوطنية للأمن السيبراني، ويعرض حدود كل قدرة دون ادعاء اعتماد أو امتثال كامل." icon={ClipboardCheck} badge="NCA • مواءمة استرشادية" />

      <section className="compliance-warning">
        <ShieldAlert size={22} />
        <div><strong>ليست شهادة امتثال أو اعتمادًا من الهيئة</strong><p>تطبيق الضوابط يُقيّم على مستوى الجهة كاملة: الحوكمة والسياسات والأشخاص والتقنية والأدلة التشغيلية. يوضح هذا المركز أين تساعد المنصة فقط.</p></div>
      </section>

      <section className="assurance-grid">
        <article><span><LockKeyhole size={22} /></span><div><strong>السرية</strong><p>تشفير محلي، تقليل الإرسال، واكتشاف البيانات الحساسة قبل المشاركة.</p></div></article>
        <article><span><ShieldCheck size={22} /></span><div><strong>السلامة</strong><p>SHA-256، تحقق بعد فك التشفير، ونوع ملف مبني على البصمة لا الاسم.</p></div></article>
        <article><span><DatabaseBackup size={22} /></span><div><strong>التوافر</strong><p>نسخة احتياطية مشفرة قابلة للاستعادة ومسؤولية واضحة لاختبارها.</p></div></article>
      </section>

      <section className="control-panel">
        <div className="section-heading"><div><span>الإصدارات المرجعية الحالية</span><h3>ECC 2:2024 • DCC 1:2022 • NCS-2:2025</h3></div><span className="count-pill">{ncaControlRows.length}</span></div>
        <div className="status-legend"><span className="available">قدرة موجودة</span><span className="partial">مواءمة جزئية</span><span className="organizational">يتطلب حلًا مؤسسيًا</span></div>
        <div className="control-list">
          {ncaControlRows.map((row) => (
            <article key={row.control}>
              <div className="control-code"><code>{row.control}</code><span className={row.status}>{statusLabel[row.status]}</span></div>
              <div className="control-copy"><strong>{row.title}</strong><p>{row.capability}</p><small><Info size={13} />{row.note}</small></div>
            </article>
          ))}
        </div>
      </section>

      <section className="industry-panel">
        <div className="section-heading"><div><span>ممارسات شركات أمن وتقنية كبرى</span><h3>مبادئ أُخذت في التصميم</h3></div><ExternalLink size={18} /></div>
        <div className="industry-grid">
          <a href="https://www.microsoft.com/en-us/security/business/zero-trust" target="_blank" rel="noreferrer"><span>Microsoft Zero Trust</span><strong>تحقق صريح • أقل صلاحية • افتراض الاختراق</strong><p>انعكس ذلك في القفل الافتراضي، المعالجة المحلية وعدم الثقة بالاسم الظاهر للملف أو المرسل.</p><ExternalLink size={15} /></a>
          <a href="https://learn.microsoft.com/en-us/compliance/assurance/assurance-microsoft-security-development-lifecycle" target="_blank" rel="noreferrer"><span>Microsoft SDL</span><strong>أمن ضمن دورة التطوير</strong><p>متطلبات وتصميم وتنفيذ وتحقق وإصدار، مع حدود موثقة بدل وعود مطلقة.</p><ExternalLink size={15} /></a>
          <a href="https://support.google.com/mail/answer/180707?co=GENIE.Platform%3DDesktop&amp;hl=en" target="_blank" rel="noreferrer"><span>Google Gmail Security</span><strong>SPF وDKIM إشارات وليست ضمانًا</strong><p>لذلك يعرض فاحص البريد المصادقة مع السياق والروابط والمرفقات واختلاف النطاقات.</p><ExternalLink size={15} /></a>
          <a href="https://www.cloudflare.com/learning/security/glossary/what-is-zero-trust/" target="_blank" rel="noreferrer"><span>Cloudflare Zero Trust</span><strong>لا ثقة افتراضية ودفاع متعدد الطبقات</strong><p>تُجمع عدة مؤشرات مستقلة قبل رفع درجة الخطر ولا تعتمد النتيجة على عامل واحد.</p><ExternalLink size={15} /></a>
        </div>
      </section>

      <section className="official-sources">
        <div><span>المصادر الرسمية</span><h3>راجع النص الأصلي للضوابط</h3><p>المصفوفة تفسير تقني لقدرات المنصة؛ النص العربي الرسمي للهيئة هو المرجع عند التعارض.</p></div>
        <div>
          <a href="https://nca.gov.sa/en/regulatory-documents/controls-list/ecc/" target="_blank" rel="noreferrer">الضوابط الأساسية ECC <ExternalLink size={14} /></a>
          <a href="https://nca.gov.sa/en/regulatory-documents/controls-list/dcc/" target="_blank" rel="noreferrer">ضوابط الأمن السيبراني للبيانات DCC <ExternalLink size={14} /></a>
          <a href="https://nca.gov.sa/en/regulatory-documents/frameworks-and-standard-list/ncs/" target="_blank" rel="noreferrer">المعايير الوطنية للتشفير NCS <ExternalLink size={14} /></a>
        </div>
      </section>
    </div>
  );
}

const quiz = [
  { question: "وصلك رابط لتحديث بيانات البنك خلال ساعة وإلا سيُوقف الحساب. ما التصرف الأفضل؟", options: ["فتح الرابط بسرعة", "إرسال الرابط لصديق", "فتح تطبيق البنك الرسمي والتحقق", "الرد بطلب تفاصيل"], correct: 2, explanation: "افتح قناة موثوقة بنفسك؛ لا تعتمد على رابط الرسالة أو رقم المرسل." },
  { question: "طلب منك موظف عبر الهاتف رمز التحقق OTP لتأكيد هويتك. ماذا تفعل؟", options: ["أعطيه الرمز", "أعطيه آخر رقمين فقط", "أرفض وأنهي المكالمة", "أرسل الرمز برسالة"], correct: 2, explanation: "رمز التحقق يثبت العملية لصالح من يدخله، ولا يحتاج الموظف الحقيقي إلى معرفته." },
  { question: "أي عبارة مرور أقوى غالبًا؟", options: ["Abdullah2003", "P@ssw0rd", "قهوة-مطر-نافذة-47!", "1234567890"], correct: 2, explanation: "العبارة الطويلة والفريدة أسهل للتذكر وأصعب كثيرًا في التخمين." },
  { question: "ما أفضل وسيلة لضمان توافر ملفاتك الحساسة؟", options: ["تركها على جهاز واحد", "إرسالها لنفسك دون تشفير", "نسخة احتياطية مشفرة ومختبرة", "تغيير اسم الملف"], correct: 2, explanation: "النسخة المشفرة والمختبرة تساعدك على الاستعادة دون كشف المحتوى." },
  { question: "اكتشفت أن كلمة مرورك ظهرت في تسرب. ما أول خطوة؟", options: ["انتظار إشعار الموقع", "تغييرها في كل حساب يستخدمها", "حذف البريد الإلكتروني", "إخفاء اسم المستخدم"], correct: 1, explanation: "غيّرها فورًا، ولا تعِد استخدامها، ثم فعّل المصادقة متعددة العوامل." },
];

function LearnModule({ onStats }: { onStats: () => Promise<void> }) {
  const [started, setStarted] = useState(false);
  const [index, setIndex] = useState(0);
  const [selected, setSelected] = useState<number | null>(null);
  const [answered, setAnswered] = useState(false);
  const [correct, setCorrect] = useState(0);
  const [completed, setCompleted] = useState(false);
  const [previousScore, setPreviousScore] = useState<number | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setPreviousScore(localStorage.getItem("haseen.learn.score") === null ? null : Number(localStorage.getItem("haseen.learn.score"))), 0);
    return () => window.clearTimeout(timer);
  }, []);

  const choose = (option: number) => {
    if (answered) return;
    setSelected(option); setAnswered(true);
    if (option === quiz[index].correct) setCorrect((value) => value + 1);
  };

  const next = async () => {
    if (index < quiz.length - 1) { setIndex((value) => value + 1); setSelected(null); setAnswered(false); return; }
    const finalCorrect = correct;
    const score = Math.round((finalCorrect / quiz.length) * 100);
    localStorage.setItem("haseen.learn.score", String(score));
    setPreviousScore(score);
    setCompleted(true);
    await onStats();
  };

  const restart = () => { setStarted(true); setIndex(0); setSelected(null); setAnswered(false); setCorrect(0); setCompleted(false); };

  return (
    <div className="module-view">
      <ModuleHeader eyebrow="وعي عملي قابل للقياس" title="تدرّب قبل أن تصبح هدفًا" description="سيناريوهات قصيرة مستوحاة من مواقف يومية تساعدك على اتخاذ القرار الأمني الصحيح بثقة." icon={GraduationCap} badge="دروس واختبار" />
      <section className="learning-overview">
        <div className="learning-hero">
          <span className="learning-icon"><BookOpen size={30} /></span>
          <div><span>مسار حماية المعلومات الشخصية</span><h3>خمس دقائق تغيّر طريقة تعاملك مع الرسائل والبيانات</h3><p>تعرّف على التصيد، كلمات المرور، رموز التحقق، النسخ الاحتياطي، والاستجابة للتسرب.</p></div>
          <div className="learning-score"><strong>{previousScore ?? "—"}</strong><span>{previousScore !== null ? "% آخر نتيجة" : "لم تختبر بعد"}</span></div>
        </div>

        <div className="lesson-grid">
          <Lesson icon={MessageSquareWarning} title="اكتشاف التصيد" description="اقرأ اللغة والروابط قبل النقر." minutes="3 دقائق" />
          <Lesson icon={KeyRound} title="هوية رقمية أقوى" description="عبارات المرور والمصادقة الإضافية." minutes="4 دقائق" />
          <Lesson icon={FileKey2} title="مشاركة أقل مخاطرة" description="ما الذي يجب حجبه قبل الإرسال؟" minutes="3 دقائق" />
          <Lesson icon={DatabaseBackup} title="خطة الاستعادة" description="نسخة مشفرة يمكن الاعتماد عليها." minutes="2 دقيقتان" />
        </div>
      </section>

      <section className="quiz-panel">
        {!started ? (
          <div className="quiz-intro"><div className="quiz-mark"><Award size={38} /></div><span>اختبار أمين السريع</span><h3>هل قراراتك اليومية تحمي معلوماتك؟</h3><p>5 مواقف عملية، مع تفسير مباشر بعد كل إجابة. لا نطلب أي بيانات شخصية.</p><div className="quiz-facts"><span><CircleHelp size={16} /> 5 أسئلة</span><span><Gauge size={16} /> قرابة دقيقتين</span><span><Lightbulb size={16} /> شرح فوري</span></div><button className="primary-button" onClick={() => setStarted(true)}>ابدأ الاختبار <ArrowLeft size={17} /></button></div>
        ) : completed ? (
          <div className="quiz-complete"><div className="completion-ring"><Award size={34} /><strong>{Math.round((correct / quiz.length) * 100)}%</strong></div><span>اكتمل الاختبار</span><h3>{correct >= 4 ? "ممتاز — وعيك الأمني قوي" : correct >= 3 ? "جيد — بقيت بعض النقاط" : "بداية جيدة — راجع التفسيرات"}</h3><p>أجبت إجابة صحيحة عن {correct} من {quiz.length}. يمكنك إعادة الاختبار لتثبيت القرارات الصحيحة.</p><button className="secondary-light" onClick={restart}><RefreshCw size={16} /> إعادة الاختبار</button></div>
        ) : (
          <div className="quiz-question">
            <div className="quiz-progress"><span>السؤال {index + 1} من {quiz.length}</span><div><i style={{ width: ((index + 1) / quiz.length) * 100 + "%" }} /></div><strong>{correct} صحيحة</strong></div>
            <h3>{quiz[index].question}</h3>
            <div className="answer-list">{quiz[index].options.map((option, optionIndex) => {
              let className = "answer-option";
              if (answered && optionIndex === quiz[index].correct) className += " correct";
              else if (answered && optionIndex === selected) className += " wrong";
              return <button className={className} key={option} onClick={() => choose(optionIndex)} disabled={answered}><span>{String.fromCharCode(65 + optionIndex)}</span>{option}{answered && optionIndex === quiz[index].correct && <CheckCircle2 size={19} />}</button>;
            })}</div>
            {answered && <div className={selected === quiz[index].correct ? "answer-explanation correct" : "answer-explanation"}><Lightbulb size={19} /><div><strong>{selected === quiz[index].correct ? "إجابة صحيحة" : "الإجابة الأفضل موضحة بالأعلى"}</strong><p>{quiz[index].explanation}</p></div></div>}
            {answered && <button className="primary-button next-question" onClick={() => void next()}>{index === quiz.length - 1 ? "عرض النتيجة" : "السؤال التالي"} <ArrowLeft size={17} /></button>}
          </div>
        )}
      </section>
    </div>
  );
}

function Lesson({ icon: Icon, title, description, minutes }: { icon: typeof Lock; title: string; description: string; minutes: string }) {
  return <article className="lesson-card"><span><Icon size={22} /></span><div><strong>{title}</strong><p>{description}</p><small>{minutes}</small></div><ChevronLeft size={18} /></article>;
}
