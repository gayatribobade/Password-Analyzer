import React, { useState, useEffect, useMemo, useRef, useCallback } from "react";
import {
  Shield, ShieldCheck, ShieldAlert, ShieldX, Lock, Eye, EyeOff, Check, X,
  Copy, RefreshCw, User, Settings, LogOut, ChevronRight, Terminal, Menu,
  Home, BookOpen, Sliders, AlertTriangle, KeyRound, Github, Mail, Sun, Moon,
  Trash2, ArrowRight, Fingerprint, Activity, Clock, Hash, ScanLine
} from "lucide-react";

/* ---------------------------------------------------------------------- */
/*  Font injection (best-effort, falls back to system mono/sans cleanly)  */
/* ---------------------------------------------------------------------- */
function useGoogleFonts() {
  useEffect(() => {
    if (document.getElementById("pwa-fonts")) return;
    const link = document.createElement("link");
    link.id = "pwa-fonts";
    link.rel = "stylesheet";
    link.href =
      "https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700;800&family=Inter:wght@400;500;600;700&display=swap";
    document.head.appendChild(link);
  }, []);
}

/* ---------------------------------------------------------------------- */
/*  Password analysis engine                                              */
/* ---------------------------------------------------------------------- */
const COMMON_PASSWORDS = new Set([
  "password","123456","123456789","qwerty","abc123","password1","111111",
  "12345678","1234567","letmein","1234567890","dragon","baseball","iloveyou",
  "trustno1","sunshine","master","welcome","shadow","ashley","football",
  "jesus","michael","ninja","mustang","password123","admin","login",
  "princess","qwerty123","solo","starwars","freedom","whatever","batman",
  "superman","monkey","charlie","donald","hello","access","flower"
]);

const KEYBOARD_PATTERNS = [
  "qwerty","qwertyuiop","asdfgh","asdfghjkl","zxcvbn","zxcvbnm","qazwsx",
  "1qaz2wsx","1q2w3e","!qaz2wsx"
];

function hasSequential(pw) {
  const lower = pw.toLowerCase();
  const seqs = ["abcdefghijklmnopqrstuvwxyz", "0123456789"];
  for (const seq of seqs) {
    for (let i = 0; i <= seq.length - 3; i++) {
      const fwd = seq.slice(i, i + 3);
      const rev = fwd.split("").reverse().join("");
      if (lower.includes(fwd) || lower.includes(rev)) return true;
    }
  }
  return false;
}

function hasKeyboardPattern(pw) {
  const lower = pw.toLowerCase();
  return KEYBOARD_PATTERNS.some((p) => lower.includes(p));
}

function hasRepeats(pw) {
  return /(.)\1{2,}/.test(pw);
}

function analyzePassword(pw) {
  const length = pw.length;
  const hasUpper = /[A-Z]/.test(pw);
  const hasLower = /[a-z]/.test(pw);
  const hasDigit = /[0-9]/.test(pw);
  const hasSymbol = /[^A-Za-z0-9]/.test(pw);
  const isCommon = COMMON_PASSWORDS.has(pw.toLowerCase());
  const sequential = hasSequential(pw);
  const keyboardPattern = hasKeyboardPattern(pw);
  const repeats = hasRepeats(pw);

  let poolSize = 0;
  if (hasUpper) poolSize += 26;
  if (hasLower) poolSize += 26;
  if (hasDigit) poolSize += 10;
  if (hasSymbol) poolSize += 32;
  if (poolSize === 0) poolSize = 1;

  let entropy = length > 0 ? length * Math.log2(poolSize) : 0;

  // Penalties for weak patterns
  if (isCommon) entropy = Math.min(entropy, 8);
  if (sequential) entropy *= 0.6;
  if (keyboardPattern) entropy *= 0.5;
  if (repeats) entropy *= 0.7;
  entropy = Math.round(entropy * 10) / 10;

  let level = 0; // 0-4
  if (length === 0) level = -1;
  else if (entropy < 28) level = 0;
  else if (entropy < 36) level = 1;
  else if (entropy < 60) level = 2;
  else if (entropy < 80) level = 3;
  else level = 4;

  const LEVELS = [
    { label: "Very Weak", color: "rose" },
    { label: "Weak", color: "orange" },
    { label: "Fair", color: "amber" },
    { label: "Strong", color: "emerald" },
    { label: "Very Strong", color: "cyan" },
  ];

  // crack time — assume 10 billion guesses/sec (fast offline attack)
  const guesses = Math.pow(2, Math.max(entropy, 0));
  const seconds = guesses / 1e10;
  const crackTime = formatDuration(seconds);

  const checks = [
    { key: "length", label: "At least 12 characters", pass: length >= 12 },
    { key: "upper", label: "Contains uppercase letter", pass: hasUpper },
    { key: "lower", label: "Contains lowercase letter", pass: hasLower },
    { key: "digit", label: "Contains a number", pass: hasDigit },
    { key: "symbol", label: "Contains a special character", pass: hasSymbol },
    { key: "common", label: "Not a known leaked password", pass: !isCommon },
    { key: "sequential", label: "No sequential patterns (abc, 123)", pass: !sequential },
    { key: "keyboard", label: "No keyboard-walk patterns (qwerty)", pass: !keyboardPattern },
    { key: "repeats", label: "No repeated characters (aaa, 111)", pass: !repeats },
  ];

  const warnings = [];
  if (isCommon) warnings.push("This password appears in known breach/leak lists.");
  if (sequential) warnings.push("Sequential characters detected — easy to guess.");
  if (keyboardPattern) warnings.push("Keyboard-walk pattern detected (e.g. qwerty).");
  if (repeats) warnings.push("Repeated character runs weaken this password.");
  if (length > 0 && length < 8) warnings.push("Too short — aim for 12+ characters.");

  return { length, entropy, level, levelInfo: LEVELS[Math.max(level, 0)], crackTime, checks, warnings, poolSize };
}

function formatDuration(seconds) {
  if (!isFinite(seconds) || seconds < 0) return "instantly";
  if (seconds < 1) return "instantly";
  const units = [
    ["century", 3153600000], ["year", 31536000], ["day", 86400],
    ["hour", 3600], ["minute", 60], ["second", 1],
  ];
  if (seconds > 3153600000 * 1000) return "trillions of years";
  for (const [name, secs] of units) {
    if (seconds >= secs) {
      const val = Math.round(seconds / secs);
      return `${val.toLocaleString()} ${name}${val !== 1 ? "s" : ""}`;
    }
  }
  return "instantly";
}

function generatePassword({ length, upper, lower, digits, symbols }) {
  const pools = [];
  if (upper) pools.push("ABCDEFGHJKLMNPQRSTUVWXYZ");
  if (lower) pools.push("abcdefghijkmnpqrstuvwxyz");
  if (digits) pools.push("23456789");
  if (symbols) pools.push("!@#$%^&*-_=+?");
  if (pools.length === 0) pools.push("abcdefghijkmnpqrstuvwxyz");
  const all = pools.join("");
  const arr = new Uint32Array(length);
  crypto.getRandomValues(arr);
  let out = "";
  for (let i = 0; i < length; i++) {
    out += all[arr[i] % all.length];
  }
  return out;
}

/* ---------------------------------------------------------------------- */
/*  Small shared UI primitives                                            */
/* ---------------------------------------------------------------------- */
function TerminalWindow({ title, children, className = "" }) {
  return (
    <div className={`rounded-lg border border-slate-800 bg-slate-900/70 shadow-2xl shadow-black/40 overflow-hidden ${className}`}>
      <div className="flex items-center gap-2 px-4 py-2.5 border-b border-slate-800 bg-slate-950/60">
        <span className="w-2.5 h-2.5 rounded-full bg-rose-500/70" />
        <span className="w-2.5 h-2.5 rounded-full bg-amber-500/70" />
        <span className="w-2.5 h-2.5 rounded-full bg-emerald-500/70" />
        <span className="ml-3 text-xs font-mono text-slate-500 tracking-wide">{title}</span>
      </div>
      <div className="p-5 sm:p-6">{children}</div>
    </div>
  );
}

function Toast({ toasts }) {
  return (
    <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2 items-end pointer-events-none">
      {toasts.map((t) => (
        <div
          key={t.id}
          className="pointer-events-auto flex items-center gap-2 bg-slate-900 border border-emerald-500/30 text-slate-100 text-sm font-mono px-4 py-2.5 rounded-md shadow-lg shadow-black/50 animate-[fadein_0.2s_ease-out]"
        >
          <Check className="w-4 h-4 text-emerald-400 shrink-0" />
          {t.message}
        </div>
      ))}
    </div>
  );
}

function useToasts() {
  const [toasts, setToasts] = useState([]);
  const push = useCallback((message) => {
    const id = Math.random().toString(36).slice(2);
    setToasts((t) => [...t, { id, message }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 2600);
  }, []);
  return { toasts, push };
}

function StrengthBar({ level }) {
  const colors = ["bg-rose-500", "bg-orange-500", "bg-amber-400", "bg-emerald-400", "bg-cyan-400"];
  return (
    <div className="flex gap-1.5 w-full">
      {[0, 1, 2, 3, 4].map((i) => (
        <div
          key={i}
          className={`h-1.5 flex-1 rounded-full transition-colors duration-300 ${
            level >= 0 && i <= level ? colors[level] : "bg-slate-800"
          }`}
        />
      ))}
    </div>
  );
}

/* ---------------------------------------------------------------------- */
/*  Nav                                                                    */
/* ---------------------------------------------------------------------- */
function Navbar({ page, setPage, loggedIn, username, logout }) {
  const [open, setOpen] = useState(false);
  const links = [
    { id: "landing", label: "Home", icon: Home },
    { id: "analyzer", label: "Analyzer", icon: Terminal },
    { id: "learn", label: "Learn", icon: BookOpen },
  ];
  return (
    <nav className="sticky top-0 z-40 backdrop-blur-md bg-slate-950/80 border-b border-slate-800/80">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
        <button onClick={() => setPage("landing")} className="flex items-center gap-2 group">
          <div className="w-8 h-8 rounded-md bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center group-hover:border-emerald-400 transition-colors">
            <Terminal className="w-4 h-4 text-emerald-400" />
          </div>
          <span className="font-mono font-bold text-slate-100 text-sm tracking-tight">
            pwd<span className="text-emerald-400">_</span>analyzer
          </span>
        </button>

        <div className="hidden md:flex items-center gap-1">
          {links.map((l) => (
            <button
              key={l.id}
              onClick={() => setPage(l.id)}
              className={`px-3 py-2 rounded-md text-sm font-medium flex items-center gap-1.5 transition-colors ${
                page === l.id ? "text-emerald-400 bg-emerald-500/10" : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60"
              }`}
            >
              <l.icon className="w-4 h-4" />
              {l.label}
            </button>
          ))}
        </div>

        <div className="hidden md:flex items-center gap-2">
          {loggedIn ? (
            <>
              <button
                onClick={() => setPage("profile")}
                className={`px-3 py-2 rounded-md text-sm font-medium flex items-center gap-1.5 transition-colors ${
                  page === "profile" ? "text-cyan-400 bg-cyan-500/10" : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60"
                }`}
              >
                <User className="w-4 h-4" />
                {username}
              </button>
              <button onClick={logout} className="p-2 rounded-md text-slate-400 hover:text-rose-400 hover:bg-slate-800/60 transition-colors" title="Log out">
                <LogOut className="w-4 h-4" />
              </button>
            </>
          ) : (
            <button
              onClick={() => setPage("auth")}
              className="px-4 py-2 rounded-md text-sm font-semibold bg-emerald-500 text-slate-950 hover:bg-emerald-400 transition-colors"
            >
              Sign In
            </button>
          )}
        </div>

        <button className="md:hidden text-slate-300" onClick={() => setOpen((o) => !o)}>
          <Menu className="w-6 h-6" />
        </button>
      </div>

      {open && (
        <div className="md:hidden border-t border-slate-800 px-4 py-3 flex flex-col gap-1 bg-slate-950">
          {links.map((l) => (
            <button
              key={l.id}
              onClick={() => { setPage(l.id); setOpen(false); }}
              className="text-left px-3 py-2.5 rounded-md text-sm font-medium text-slate-300 hover:bg-slate-800/60 flex items-center gap-2"
            >
              <l.icon className="w-4 h-4" /> {l.label}
            </button>
          ))}
          {loggedIn ? (
            <>
              <button onClick={() => { setPage("profile"); setOpen(false); }} className="text-left px-3 py-2.5 rounded-md text-sm font-medium text-slate-300 hover:bg-slate-800/60 flex items-center gap-2">
                <User className="w-4 h-4" /> {username}
              </button>
              <button onClick={logout} className="text-left px-3 py-2.5 rounded-md text-sm font-medium text-rose-400 hover:bg-slate-800/60 flex items-center gap-2">
                <LogOut className="w-4 h-4" /> Log out
              </button>
            </>
          ) : (
            <button onClick={() => { setPage("auth"); setOpen(false); }} className="text-left px-3 py-2.5 rounded-md text-sm font-semibold text-emerald-400">
              Sign In
            </button>
          )}
        </div>
      )}
    </nav>
  );
}

/* ---------------------------------------------------------------------- */
/*  Landing Page                                                          */
/* ---------------------------------------------------------------------- */
function Landing({ setPage }) {
  const features = [
    { icon: Activity, title: "Real-time strength check", desc: "Every keystroke is scored instantly using entropy-based analysis — no delays, no round trips." },
    { icon: ScanLine, title: "Breach pattern detection", desc: "Flags common leaked passwords, keyboard walks, and sequential patterns before they become a liability." },
    { icon: KeyRound, title: "Strong password generator", desc: "Generate cryptographically random passwords with full control over length and character sets." },
    { icon: BookOpen, title: "Practical security tips", desc: "Short, clear guidance on password managers, 2FA, and phishing — no jargon." },
  ];

  return (
    <div>
      {/* Hero */}
      <section className="relative overflow-hidden border-b border-slate-800">
        <div
          className="absolute inset-0 opacity-[0.07] pointer-events-none"
          style={{
            backgroundImage:
              "linear-gradient(rgba(52,211,153,0.6) 1px, transparent 1px), linear-gradient(90deg, rgba(52,211,153,0.6) 1px, transparent 1px)",
            backgroundSize: "36px 36px",
          }}
        />
        <div className="relative max-w-6xl mx-auto px-4 sm:px-6 pt-20 pb-24 sm:pt-28 sm:pb-32">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-slate-800 bg-slate-900/80 text-xs font-mono text-emerald-400 mb-6">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
            100% client-side · nothing ever leaves your browser
          </div>
          <h1 className="text-4xl sm:text-6xl font-bold font-mono text-slate-50 tracking-tight max-w-3xl leading-[1.1]">
            Know how strong your password <span className="text-emerald-400">really</span> is.
          </h1>
          <p className="mt-6 text-lg text-slate-400 max-w-xl leading-relaxed">
            Password Analyzer runs a full entropy and pattern audit on your credentials in real time —
            entirely on-device. See exactly how long it would take an attacker to crack it, and fix it before you ship it.
          </p>
          <div className="mt-9 flex flex-col sm:flex-row gap-3">
            <button
              onClick={() => setPage("analyzer")}
              className="inline-flex items-center justify-center gap-2 px-6 py-3 rounded-md bg-emerald-500 text-slate-950 font-semibold hover:bg-emerald-400 transition-colors"
            >
              <Terminal className="w-4 h-4" /> Analyze a Password
            </button>
            <button
              onClick={() => setPage("auth")}
              className="inline-flex items-center justify-center gap-2 px-6 py-3 rounded-md border border-slate-700 text-slate-200 font-semibold hover:border-slate-500 hover:bg-slate-900 transition-colors"
            >
              Create Free Account <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </section>

      {/* Features */}
      <section className="max-w-6xl mx-auto px-4 sm:px-6 py-16 sm:py-20">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {features.map((f) => (
            <div key={f.title} className="p-5 rounded-lg border border-slate-800 bg-slate-900/50 hover:border-slate-700 transition-colors">
              <div className="w-9 h-9 rounded-md bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center mb-4">
                <f.icon className="w-5 h-5 text-cyan-400" />
              </div>
              <h3 className="font-mono font-semibold text-slate-100 text-sm mb-2">{f.title}</h3>
              <p className="text-sm text-slate-400 leading-relaxed">{f.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-slate-800">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-10 flex flex-col sm:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-2 text-xs font-mono text-slate-500">
            <Lock className="w-3.5 h-3.5 text-emerald-400" />
            🔒 Analyzed locally — never sent anywhere
          </div>
          <div className="flex gap-5 text-sm text-slate-500">
            <button onClick={() => setPage("landing")} className="hover:text-slate-300">Home</button>
            <button onClick={() => setPage("analyzer")} className="hover:text-slate-300">Analyzer</button>
            <button onClick={() => setPage("learn")} className="hover:text-slate-300">Learn</button>
          </div>
        </div>
      </footer>
    </div>
  );
}

/* ---------------------------------------------------------------------- */
/*  Auth Page                                                              */
/* ---------------------------------------------------------------------- */
function Field({ label, children }) {
  return (
    <label className="block">
      <span className="block text-xs font-mono text-slate-400 mb-1.5">{label}</span>
      {children}
    </label>
  );
}

function AuthPage({ onLogin, push }) {
  const [mode, setMode] = useState("login"); // login | signup | forgot
  const [showPw, setShowPw] = useState(false);
  const [form, setForm] = useState({ email: "", username: "", password: "", confirm: "" });
  const [errors, setErrors] = useState({});
  const analysis = useMemo(() => analyzePassword(form.password), [form.password]);

  const update = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }));

  const validate = () => {
    const errs = {};
    if (mode !== "forgot") {
      if (!form.email.includes("@")) errs.email = "Enter a valid email address.";
      if (!form.password) errs.password = "Password is required.";
    } else {
      if (!form.email.includes("@")) errs.email = "Enter a valid email address.";
    }
    if (mode === "signup") {
      if (!form.username.trim()) errs.username = "Choose a username.";
      if (form.password.length < 8) errs.password = "Use at least 8 characters.";
      if (form.confirm !== form.password) errs.confirm = "Passwords don't match.";
    }
    setErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const submit = (e) => {
    e.preventDefault();
    if (!validate()) return;
    if (mode === "forgot") {
      push(`Reset link sent to ${form.email}`);
      setMode("login");
      return;
    }
    onLogin(mode === "signup" ? form.username || form.email.split("@")[0] : form.email.split("@")[0]);
    push(mode === "signup" ? "Account created — welcome!" : "Signed in successfully");
  };

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 py-14 sm:py-20">
      <div className="max-w-md mx-auto">
        <TerminalWindow title={mode === "forgot" ? "reset_password.sh" : mode === "signup" ? "create_account.sh" : "login.sh"}>
          <div className="flex items-center gap-2 mb-6">
            <div className="w-9 h-9 rounded-md bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center">
              <Fingerprint className="w-5 h-5 text-emerald-400" />
            </div>
            <div>
              <h2 className="font-mono font-bold text-slate-100 text-base">
                {mode === "forgot" ? "Reset your password" : mode === "signup" ? "Create your account" : "Welcome back"}
              </h2>
              <p className="text-xs text-slate-500">
                {mode === "forgot" ? "We'll email you a reset link" : mode === "signup" ? "Takes less than a minute" : "Sign in to continue"}
              </p>
            </div>
          </div>

          <form onSubmit={submit} className="space-y-4" noValidate>
            <Field label="Email">
              <input
                type="email"
                value={form.email}
                onChange={update("email")}
                placeholder="you@example.com"
                className={`w-full bg-slate-950 border rounded-md px-3 py-2.5 text-sm text-slate-100 placeholder-slate-600 outline-none focus:ring-2 transition-shadow ${
                  errors.email ? "border-rose-500/60 focus:ring-rose-500/30" : "border-slate-700 focus:ring-emerald-500/30 focus:border-emerald-500/60"
                }`}
              />
              {errors.email && <span className="text-xs text-rose-400 mt-1 block">{errors.email}</span>}
            </Field>

            {mode === "signup" && (
              <Field label="Username">
                <input
                  type="text"
                  value={form.username}
                  onChange={update("username")}
                  placeholder="h4x0r_23"
                  className={`w-full bg-slate-950 border rounded-md px-3 py-2.5 text-sm text-slate-100 placeholder-slate-600 outline-none focus:ring-2 transition-shadow ${
                    errors.username ? "border-rose-500/60 focus:ring-rose-500/30" : "border-slate-700 focus:ring-emerald-500/30 focus:border-emerald-500/60"
                  }`}
                />
                {errors.username && <span className="text-xs text-rose-400 mt-1 block">{errors.username}</span>}
              </Field>
            )}

            {mode !== "forgot" && (
              <Field label="Password">
                <div className="relative">
                  <input
                    type={showPw ? "text" : "password"}
                    value={form.password}
                    onChange={update("password")}
                    placeholder="••••••••••••"
                    className={`w-full bg-slate-950 border rounded-md px-3 py-2.5 pr-10 text-sm text-slate-100 placeholder-slate-600 outline-none focus:ring-2 transition-shadow ${
                      errors.password ? "border-rose-500/60 focus:ring-rose-500/30" : "border-slate-700 focus:ring-emerald-500/30 focus:border-emerald-500/60"
                    }`}
                  />
                  <button type="button" onClick={() => setShowPw((s) => !s)} className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300">
                    {showPw ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                {errors.password && <span className="text-xs text-rose-400 mt-1 block">{errors.password}</span>}
                {mode === "signup" && form.password && (
                  <div className="mt-2 space-y-1.5">
                    <StrengthBar level={analysis.level} />
                    <span className={`text-xs font-mono text-${analysis.levelInfo.color}-400`}>{analysis.levelInfo.label}</span>
                  </div>
                )}
              </Field>
            )}

            {mode === "signup" && (
              <Field label="Confirm Password">
                <input
                  type={showPw ? "text" : "password"}
                  value={form.confirm}
                  onChange={update("confirm")}
                  placeholder="••••••••••••"
                  className={`w-full bg-slate-950 border rounded-md px-3 py-2.5 text-sm text-slate-100 placeholder-slate-600 outline-none focus:ring-2 transition-shadow ${
                    errors.confirm ? "border-rose-500/60 focus:ring-rose-500/30" : "border-slate-700 focus:ring-emerald-500/30 focus:border-emerald-500/60"
                  }`}
                />
                {errors.confirm && <span className="text-xs text-rose-400 mt-1 block">{errors.confirm}</span>}
              </Field>
            )}

            {mode === "login" && (
              <div className="flex justify-end -mt-1">
                <button type="button" onClick={() => setMode("forgot")} className="text-xs text-cyan-400 hover:text-cyan-300 font-mono">
                  Forgot password?
                </button>
              </div>
            )}

            <button type="submit" className="w-full py-2.5 rounded-md bg-emerald-500 text-slate-950 font-semibold text-sm hover:bg-emerald-400 transition-colors flex items-center justify-center gap-2">
              {mode === "forgot" ? "Send reset link" : mode === "signup" ? "Create account" : "Sign in"}
              <ChevronRight className="w-4 h-4" />
            </button>
          </form>

          {mode !== "forgot" && (
            <>
              <div className="flex items-center gap-3 my-6">
                <div className="h-px flex-1 bg-slate-800" />
                <span className="text-xs text-slate-600 font-mono">or continue with</span>
                <div className="h-px flex-1 bg-slate-800" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <button type="button" onClick={() => push("Google sign-in isn't wired up in this demo")} className="flex items-center justify-center gap-2 py-2.5 rounded-md border border-slate-700 text-slate-300 text-sm hover:bg-slate-800/60 transition-colors">
                  <Mail className="w-4 h-4" /> Google
                </button>
                <button type="button" onClick={() => push("GitHub sign-in isn't wired up in this demo")} className="flex items-center justify-center gap-2 py-2.5 rounded-md border border-slate-700 text-slate-300 text-sm hover:bg-slate-800/60 transition-colors">
                  <Github className="w-4 h-4" /> GitHub
                </button>
              </div>
            </>
          )}

          <p className="text-center text-sm text-slate-500 mt-6">
            {mode === "forgot" ? (
              <button onClick={() => setMode("login")} className="text-emerald-400 hover:text-emerald-300 font-medium">Back to sign in</button>
            ) : mode === "login" ? (
              <>Don't have an account? <button onClick={() => setMode("signup")} className="text-emerald-400 hover:text-emerald-300 font-medium">Sign up</button></>
            ) : (
              <>Already have an account? <button onClick={() => setMode("login")} className="text-emerald-400 hover:text-emerald-300 font-medium">Sign in</button></>
            )}
          </p>
        </TerminalWindow>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------------- */
/*  Analyzer Dashboard                                                     */
/* ---------------------------------------------------------------------- */
function ScanLog({ pw, analysis }) {
  const lines = useMemo(() => {
    if (!pw) return ["$ waiting for input_"];
    const out = [`$ scanning ${pw.length} characters...`];
    analysis.checks.forEach((c) => out.push(`${c.pass ? "[ok]" : "[!!]"} ${c.label}`));
    out.push(`> entropy: ${analysis.entropy} bits`);
    out.push(`> verdict: ${analysis.levelInfo.label.toUpperCase()}`);
    return out;
  }, [pw, analysis]);

  return (
    <div className="bg-black/40 rounded-md border border-slate-800 p-3 font-mono text-xs leading-relaxed h-48 overflow-y-auto">
      {lines.map((l, i) => (
        <div
          key={i}
          className={
            l.startsWith("[ok]") ? "text-emerald-400" :
            l.startsWith("[!!]") ? "text-rose-400" :
            l.startsWith(">") ? "text-cyan-400" : "text-slate-500"
          }
        >
          {l}
        </div>
      ))}
    </div>
  );
}

function AnalyzerDashboard({ push, history, addHistory, loggedIn, setPage }) {
  const [pw, setPw] = useState("");
  const [show, setShow] = useState(false);
  const analysis = useMemo(() => analyzePassword(pw), [pw]);

  const [genLength, setGenLength] = useState(16);
  const [genUpper, setGenUpper] = useState(true);
  const [genLower, setGenLower] = useState(true);
  const [genDigits, setGenDigits] = useState(true);
  const [genSymbols, setGenSymbols] = useState(true);
  const [generated, setGenerated] = useState("");

  const debounceRef = useRef(null);
  useEffect(() => {
    if (!pw) return;
    clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => {
      addHistory(pw, analysis.levelInfo.label);
    }, 900);
    return () => clearTimeout(debounceRef.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pw]);

  const copy = (text, label) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    push(`${label} copied to clipboard`);
  };

  const doGenerate = () => {
    const g = generatePassword({ length: genLength, upper: genUpper, lower: genLower, digits: genDigits, symbols: genSymbols });
    setGenerated(g);
  };

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 py-12 sm:py-16">
      <div className="mb-8">
        <h1 className="font-mono font-bold text-2xl sm:text-3xl text-slate-50">Password Analyzer</h1>
        <p className="text-slate-400 text-sm mt-1.5">Type a password below — everything runs locally in your browser.</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
        {/* Main analyzer */}
        <div className="lg:col-span-3 space-y-6">
          <TerminalWindow title="analyzer.sh">
            <label className="block text-xs font-mono text-slate-400 mb-1.5">Enter password to analyze</label>
            <div className="relative mb-4">
              <span className="absolute left-3 top-1/2 -translate-y-1/2 text-emerald-500 font-mono text-sm">$</span>
              <input
                type={show ? "text" : "password"}
                value={pw}
                onChange={(e) => setPw(e.target.value)}
                placeholder="type or paste a password..."
                spellCheck={false}
                autoComplete="off"
                className="w-full bg-slate-950 border border-slate-700 rounded-md pl-7 pr-10 py-3 text-sm font-mono text-slate-100 placeholder-slate-600 outline-none focus:ring-2 focus:ring-emerald-500/30 focus:border-emerald-500/60 transition-shadow"
              />
              <button onClick={() => setShow((s) => !s)} className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300">
                {show ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>

            <div className="space-y-2 mb-5">
              <div className="flex items-center justify-between">
                <StrengthBar level={analysis.level} />
              </div>
              <div className="flex items-center justify-between text-xs font-mono">
                <span className={`font-semibold text-${analysis.level >= 0 ? analysis.levelInfo.color : "slate"}-400`}>
                  {analysis.level >= 0 ? analysis.levelInfo.label : "—"}
                </span>
                <span className="text-slate-500">{analysis.entropy} bits entropy</span>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 mb-5">
              <div className="rounded-md border border-slate-800 bg-slate-950/60 p-3">
                <div className="flex items-center gap-1.5 text-slate-500 text-xs font-mono mb-1"><Clock className="w-3.5 h-3.5" /> crack time</div>
                <div className="text-slate-100 font-mono text-sm font-semibold">{pw ? analysis.crackTime : "—"}</div>
              </div>
              <div className="rounded-md border border-slate-800 bg-slate-950/60 p-3">
                <div className="flex items-center gap-1.5 text-slate-500 text-xs font-mono mb-1"><Hash className="w-3.5 h-3.5" /> length</div>
                <div className="text-slate-100 font-mono text-sm font-semibold">{pw.length} chars</div>
              </div>
            </div>

            <ScanLog pw={pw} analysis={analysis} />
          </TerminalWindow>

          {/* Checklist */}
          <TerminalWindow title="criteria.log">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {analysis.checks.map((c) => (
                <div key={c.key} className="flex items-center gap-2 text-sm">
                  {c.pass ? <Check className="w-4 h-4 text-emerald-400 shrink-0" /> : <X className="w-4 h-4 text-rose-500 shrink-0" />}
                  <span className={c.pass ? "text-slate-300" : "text-slate-500"}>{c.label}</span>
                </div>
              ))}
            </div>
            {analysis.warnings.length > 0 && (
              <div className="mt-5 pt-5 border-t border-slate-800 space-y-2">
                {analysis.warnings.map((w, i) => (
                  <div key={i} className="flex items-start gap-2 text-sm text-amber-400">
                    <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" />
                    <span>{w}</span>
                  </div>
                ))}
              </div>
            )}
          </TerminalWindow>
        </div>

        {/* Sidebar: generator + history */}
        <div className="lg:col-span-2 space-y-6">
          <TerminalWindow title="generate.sh">
            <h3 className="font-mono font-semibold text-slate-100 text-sm mb-4 flex items-center gap-2">
              <Sliders className="w-4 h-4 text-cyan-400" /> Generate strong password
            </h3>

            <div className="mb-4">
              <div className="flex justify-between text-xs font-mono text-slate-400 mb-1.5">
                <span>Length</span><span className="text-cyan-400">{genLength}</span>
              </div>
              <input
                type="range" min="8" max="32" value={genLength}
                onChange={(e) => setGenLength(Number(e.target.value))}
                className="w-full accent-emerald-500"
              />
            </div>

            <div className="grid grid-cols-2 gap-2.5 mb-5">
              {[
                ["Uppercase A-Z", genUpper, setGenUpper],
                ["Lowercase a-z", genLower, setGenLower],
                ["Numbers 0-9", genDigits, setGenDigits],
                ["Symbols !@#", genSymbols, setGenSymbols],
              ].map(([label, val, setter]) => (
                <label key={label} className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                  <input type="checkbox" checked={val} onChange={(e) => setter(e.target.checked)} className="accent-emerald-500 w-3.5 h-3.5" />
                  {label}
                </label>
              ))}
            </div>

            <button onClick={doGenerate} className="w-full py-2.5 rounded-md bg-cyan-500 text-slate-950 font-semibold text-sm hover:bg-cyan-400 transition-colors flex items-center justify-center gap-2 mb-3">
              <RefreshCw className="w-4 h-4" /> Generate password
            </button>

            {generated && (
              <div className="flex items-center gap-2 bg-slate-950 border border-slate-700 rounded-md px-3 py-2.5">
                <code className="flex-1 text-sm font-mono text-emerald-400 truncate">{generated}</code>
                <button onClick={() => copy(generated, "Password")} className="text-slate-400 hover:text-slate-100 shrink-0">
                  <Copy className="w-4 h-4" />
                </button>
              </div>
            )}
          </TerminalWindow>

          <TerminalWindow title="history.log">
            <h3 className="font-mono font-semibold text-slate-100 text-sm mb-4">Session history</h3>
            {history.length === 0 ? (
              <p className="text-sm text-slate-500">Nothing analyzed yet this session. Your history clears when you leave.</p>
            ) : (
              <div className="space-y-2 max-h-64 overflow-y-auto">
                {history.slice().reverse().map((h) => (
                  <div key={h.id} className="flex items-center justify-between text-sm bg-slate-950/60 border border-slate-800 rounded-md px-3 py-2">
                    <span className="font-mono text-slate-400">{"•".repeat(Math.min(h.length, 12))}</span>
                    <span className={`text-xs font-mono text-${h.color}-400`}>{h.label}</span>
                  </div>
                ))}
              </div>
            )}
          </TerminalWindow>

          {!loggedIn && (
            <div className="rounded-lg border border-cyan-500/20 bg-cyan-500/5 p-4">
              <p className="text-sm text-slate-300">
                <button onClick={() => setPage("auth")} className="text-cyan-400 font-semibold hover:text-cyan-300">Create a free account</button> to track your stats and revisit settings.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------------- */
/*  Learn Page                                                             */
/* ---------------------------------------------------------------------- */
function LearnPage() {
  const tips = [
    { icon: KeyRound, title: "Use a unique password everywhere", body: "Reusing passwords means one breach compromises every account tied to it. Every login deserves its own credential." },
    { icon: Lock, title: "Let a password manager remember", body: "Tools like Bitwarden or 1Password generate and store strong passwords so you only need to remember one master password." },
    { icon: Shield, title: "Turn on two-factor authentication", body: "A second factor — an app code or hardware key — stops most account takeovers even if your password leaks." },
    { icon: ScanLine, title: "Watch for phishing attempts", body: "Attackers don't need to crack your password if they can trick you into typing it into a fake login page." },
    { icon: RefreshCw, title: "Rotate credentials after a breach", body: "If a service you use is compromised, change that password immediately — and anywhere else you reused it." },
    { icon: Hash, title: "Longer beats complex", body: "A 16-character passphrase is often stronger and easier to remember than a short, symbol-heavy password." },
  ];
  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 py-14 sm:py-16">
      <div className="mb-10">
        <h1 className="font-mono font-bold text-2xl sm:text-3xl text-slate-50">Security fundamentals</h1>
        <p className="text-slate-400 text-sm mt-1.5 max-w-xl">Practical habits that matter more than any single password.</p>
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {tips.map((t) => (
          <div key={t.title} className="p-5 rounded-lg border border-slate-800 bg-slate-900/50 hover:border-slate-700 transition-colors">
            <div className="w-9 h-9 rounded-md bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center mb-4">
              <t.icon className="w-5 h-5 text-emerald-400" />
            </div>
            <h3 className="font-mono font-semibold text-slate-100 text-sm mb-2">{t.title}</h3>
            <p className="text-sm text-slate-400 leading-relaxed">{t.body}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------------- */
/*  Profile Page                                                          */
/* ---------------------------------------------------------------------- */
function ProfilePage({ username, history, logout, push, theme, setTheme, setPage }) {
  const [showDelete, setShowDelete] = useState(false);
  const [pw, setPw] = useState("");
  const analysis = useMemo(() => analyzePassword(pw), [pw]);
  const avgScore = history.length
    ? Math.round((history.reduce((s, h) => s + h.level, 0) / history.length) * 25)
    : 0;

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 py-14 sm:py-16">
      <div className="flex items-center gap-3 mb-10">
        <div className="w-12 h-12 rounded-full bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center">
          <User className="w-5 h-5 text-emerald-400" />
        </div>
        <div>
          <h1 className="font-mono font-bold text-xl text-slate-50">Welcome, {username}</h1>
          <p className="text-slate-500 text-sm">Manage your account and security settings</p>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-10">
        <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
          <div className="text-slate-500 text-xs font-mono mb-1">passwords analyzed</div>
          <div className="text-2xl font-bold font-mono text-slate-50">{history.length}</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
          <div className="text-slate-500 text-xs font-mono mb-1">average strength</div>
          <div className="text-2xl font-bold font-mono text-cyan-400">{avgScore}%</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
          <div className="text-slate-500 text-xs font-mono mb-1">session started</div>
          <div className="text-2xl font-bold font-mono text-slate-50">just now</div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <TerminalWindow title="change_password.sh">
          <h3 className="font-mono font-semibold text-slate-100 text-sm mb-4">Change password</h3>
          <input
            type="password"
            value={pw}
            onChange={(e) => setPw(e.target.value)}
            placeholder="New password"
            className="w-full bg-slate-950 border border-slate-700 rounded-md px-3 py-2.5 text-sm text-slate-100 placeholder-slate-600 outline-none focus:ring-2 focus:ring-emerald-500/30 focus:border-emerald-500/60 mb-3"
          />
          {pw && (
            <div className="mb-4 space-y-1.5">
              <StrengthBar level={analysis.level} />
              <span className={`text-xs font-mono text-${analysis.levelInfo.color}-400`}>{analysis.levelInfo.label} · {analysis.entropy} bits</span>
            </div>
          )}
          <button
            onClick={() => { push("Password updated"); setPw(""); }}
            disabled={!pw}
            className="w-full py-2.5 rounded-md bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-600 text-slate-950 font-semibold text-sm hover:bg-emerald-400 transition-colors"
          >
            Update password
          </button>
        </TerminalWindow>

        <TerminalWindow title="settings.conf">
          <h3 className="font-mono font-semibold text-slate-100 text-sm mb-4">Settings</h3>
          <div className="flex items-center justify-between py-3 border-b border-slate-800">
            <span className="text-sm text-slate-300 flex items-center gap-2">
              {theme === "dark" ? <Moon className="w-4 h-4 text-slate-400" /> : <Sun className="w-4 h-4 text-amber-400" />}
              Theme
            </span>
            <button
              onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
              className="text-xs font-mono px-3 py-1.5 rounded-md border border-slate-700 text-slate-300 hover:bg-slate-800"
            >
              {theme === "dark" ? "Dark" : "Light"}
            </button>
          </div>
          <div className="flex items-center justify-between py-3 border-b border-slate-800">
            <span className="text-sm text-slate-300">Log out of this session</span>
            <button onClick={() => { logout(); setPage("landing"); }} className="text-xs font-mono px-3 py-1.5 rounded-md border border-slate-700 text-slate-300 hover:bg-slate-800">
              Log out
            </button>
          </div>
          <div className="flex items-center justify-between py-3">
            <span className="text-sm text-rose-400">Delete account</span>
            <button onClick={() => setShowDelete(true)} className="text-xs font-mono px-3 py-1.5 rounded-md border border-rose-500/30 text-rose-400 hover:bg-rose-500/10 flex items-center gap-1.5">
              <Trash2 className="w-3.5 h-3.5" /> Delete
            </button>
          </div>
        </TerminalWindow>
      </div>

      {showDelete && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 px-4">
          <div className="max-w-sm w-full rounded-lg border border-rose-500/30 bg-slate-900 p-6">
            <div className="flex items-center gap-2 mb-3">
              <AlertTriangle className="w-5 h-5 text-rose-400" />
              <h3 className="font-mono font-bold text-slate-100">Delete account?</h3>
            </div>
            <p className="text-sm text-slate-400 mb-6">This is a demo action — no real account data exists to delete.</p>
            <div className="flex gap-3">
              <button onClick={() => setShowDelete(false)} className="flex-1 py-2 rounded-md border border-slate-700 text-slate-300 text-sm hover:bg-slate-800">Cancel</button>
              <button
                onClick={() => { setShowDelete(false); logout(); setPage("landing"); push("Account deleted"); }}
                className="flex-1 py-2 rounded-md bg-rose-500 text-slate-950 text-sm font-semibold hover:bg-rose-400"
              >
                Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/* ---------------------------------------------------------------------- */
/*  Root App                                                               */
/* ---------------------------------------------------------------------- */
export default function App() {
  useGoogleFonts();
  const [page, setPage] = useState("landing");
  const [loggedIn, setLoggedIn] = useState(false);
  const [username, setUsername] = useState("");
  const [theme, setTheme] = useState("dark");
  const [history, setHistory] = useState([]);
  const { toasts, push } = useToasts();

  const handleLogin = (name) => {
    setUsername(name);
    setLoggedIn(true);
    setPage("profile");
  };
  const logout = () => {
    setLoggedIn(false);
    setUsername("");
    push("Signed out");
  };
  const addHistory = (pw, label) => {
    const a = analyzePassword(pw);
    setHistory((h) => [
      ...h.slice(-19),
      { id: Math.random().toString(36).slice(2), length: pw.length, label, level: a.level, color: a.levelInfo.color },
    ]);
  };

  const goProfile = () => (loggedIn ? setPage("profile") : setPage("auth"));

  return (
    <div className={`min-h-screen font-sans ${theme === "dark" ? "bg-slate-950 text-slate-100" : "bg-slate-100 text-slate-900"}`}
      style={{ fontFamily: "'Inter', ui-sans-serif, system-ui" }}
    >
      <style>{`
        @keyframes fadein { from { opacity:0; transform: translateY(6px);} to {opacity:1; transform: translateY(0);} }
        .font-mono { font-family: 'JetBrains Mono', ui-monospace, 'Fira Code', monospace; }
        * { scrollbar-width: thin; scrollbar-color: #334155 transparent; }
      `}</style>

      <Navbar page={page} setPage={(p) => (p === "profile" ? goProfile() : setPage(p))} loggedIn={loggedIn} username={username} logout={() => { logout(); setPage("landing"); }} />

      {page === "landing" && <Landing setPage={setPage} />}
      {page === "auth" && <AuthPage onLogin={handleLogin} push={push} />}
      {page === "analyzer" && (
        <AnalyzerDashboard push={push} history={history} addHistory={addHistory} loggedIn={loggedIn} setPage={setPage} />
      )}
      {page === "learn" && <LearnPage />}
      {page === "profile" && loggedIn && (
        <ProfilePage username={username} history={history} logout={logout} push={push} theme={theme} setTheme={setTheme} setPage={setPage} />
      )}

      <Toast toasts={toasts} />
    </div>
  );
}
