import { Lock, ShieldCheck } from "lucide-react";
import { SpotlightCard } from "../components/reactbits";
import { StatusBadge, type PqcStatus } from "../components/StatusBadge";

type TokenMode = "RS256" | "Ed25519" | "ML-DSA-65";

interface SettingsViewProps {
  authTab: "login" | "register";
  setAuthTab: (t: "login" | "register") => void;
  email: string;
  setEmail: (v: string) => void;
  password: string;
  setPassword: (v: string) => void;
  userRole: "user" | "admin";
  tokenMode: TokenMode;
  targetMode: TokenMode;
  setTargetMode: (m: TokenMode) => void;
  minMode: "classical" | "pqc";
  setMinMode: (m: "classical" | "pqc") => void;
  modeRevision: number;
  busy: boolean;
  onAuthSubmit: (e: React.FormEvent) => void;
  onApplyMode: () => void;
}

const MODE_CARDS: Array<{
  alg: TokenMode;
  status: PqcStatus;
  rfc: string;
  size: string;
  p95: string;
  note: string;
}> = [
  {
    alg: "RS256",
    status: "classical",
    rfc: "RFC 7518 · RSA-2048",
    size: "687 B",
    p95: "0.17 ms",
    note: "Legacy compatibility; vulnerable to Shor's algorithm.",
  },
  {
    alg: "Ed25519",
    status: "classical",
    rfc: "RFC 9864 · OKP",
    size: "437 B",
    p95: "0.28 ms",
    note: "Compact classical EdDSA; vulnerable to Shor's algorithm.",
  },
  {
    alg: "ML-DSA-65",
    status: "pq",
    rfc: "RFC 9964 · AKP",
    size: "4,765 B",
    p95: "0.24 ms",
    note: "Quantum-safe lattice signature. Check proxy header limits.",
  },
];

export function SettingsView(props: SettingsViewProps) {
  return (
    <div className="space-y-6">
      <div>
        <p className="section-label">Identity &amp; Runtime Crypto Policy</p>
        <h1 className="mt-1 text-xl font-semibold tracking-tight">Access &amp; Policy</h1>
        <p className="mt-1 text-xs text-ink-secondary">
          Access tokens stay strictly in memory (Authorization header). Refresh tokens use rotating HttpOnly SameSite=Strict cookies.
        </p>
      </div>

      {/* Sign in / Register Card */}
      <form onSubmit={props.onAuthSubmit} className="console-panel max-w-lg overflow-hidden">
        <div className="flex items-center justify-between border-b border-hairline px-4 py-3">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
            <h2 className="text-[13px] font-medium">Session Authentication</h2>
          </div>
          <div className="inline-flex rounded-md border border-hairline bg-well p-0.5 text-[11px]">
            {(["login", "register"] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => props.setAuthTab(t)}
                className={`rounded px-2.5 py-1 capitalize transition-colors ${
                  props.authTab === t
                    ? "bg-white/10 font-medium text-ink-primary"
                    : "text-ink-muted hover:text-ink-secondary"
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>
        <div className="space-y-3 p-4">
          <label className="block space-y-1">
            <span className="section-label">Email</span>
            <input
              type="email"
              required
              value={props.email}
              onChange={(e) => props.setEmail(e.target.value)}
              placeholder="you@domain.com"
              className="console-input w-full"
            />
          </label>
          <label className="block space-y-1">
            <span className="section-label">Password</span>
            <input
              type="password"
              required
              value={props.password}
              onChange={(e) => props.setPassword(e.target.value)}
              placeholder={props.authTab === "register" ? "Minimum 10 characters" : "Password"}
              className="console-input w-full"
            />
          </label>
          <button type="submit" disabled={props.busy} className="btn-primary w-full">
            {props.authTab === "login" ? "Sign in" : "Create account"}
          </button>
        </div>
      </form>

      {/* Admin Hot-Swappable JWT Mode Panel */}
      {props.userRole === "admin" ? (
        <div className="console-panel overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-4 py-3">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
              <h2 className="text-[13px] font-medium">Hot-Swappable JWT Signing Mode</h2>
              <span className="font-mono text-[10px] text-ink-muted">rev {props.modeRevision}</span>
            </div>
            <StatusBadge
              status={props.tokenMode === "ML-DSA-65" ? "pq" : "classical"}
              detail={`active: ${props.tokenMode}`}
            />
          </div>

          <div className="space-y-4 p-4">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {MODE_CARDS.map((card) => {
                const selected = props.targetMode === card.alg;
                return (
                  <SpotlightCard
                    key={card.alg}
                    className={`border transition-colors ${
                      selected
                        ? "border-crimson bg-crimson/[0.08]"
                        : "border-hairline bg-well hover:border-hairline-strong"
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => props.setTargetMode(card.alg)}
                      className="h-full w-full p-3.5 text-left"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-sm font-semibold">{card.alg}</span>
                        <StatusBadge status={card.status} />
                      </div>
                      <div className="mt-1 font-mono text-[10px] text-ink-muted">{card.rfc}</div>
                      <p className="mt-2 text-xs text-ink-secondary">{card.note}</p>
                      <div className="mt-3 flex items-center justify-between border-t border-hairline pt-2 font-mono text-[10px] text-ink-muted tabular-nums">
                        <span>JWT: {card.size}</span>
                        <span>Verify p95: {card.p95}</span>
                      </div>
                    </button>
                  </SpotlightCard>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-hairline pt-4">
              <div className="inline-flex rounded-md border border-hairline bg-well p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => props.setMinMode("classical")}
                  className={`rounded px-3 py-1.5 transition-colors ${
                    props.minMode === "classical"
                      ? "bg-white/10 font-medium text-ink-primary"
                      : "text-ink-muted hover:text-ink-secondary"
                  }`}
                >
                  Allow classical grace window
                </button>
                <button
                  type="button"
                  onClick={() => props.setMinMode("pqc")}
                  className={`rounded px-3 py-1.5 transition-colors ${
                    props.minMode === "pqc"
                      ? "bg-emerald-500/20 font-medium text-emerald-300"
                      : "text-ink-muted hover:text-ink-secondary"
                  }`}
                >
                  Require PQ only (min_mode=pqc)
                </button>
              </div>
              <button
                type="button"
                disabled={props.busy}
                onClick={props.onApplyMode}
                className="btn-accent"
              >
                Apply Crypto Mode
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
