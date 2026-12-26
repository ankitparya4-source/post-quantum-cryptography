import { ArrowUpRight, CheckCircle2, Circle, ScanSearch, Shield } from "lucide-react";
import { SpotlightCard } from "../components/reactbits";
import { StatusBadge, type PqcStatus } from "../components/StatusBadge";
import type { NavId } from "../components/AppShell";

interface OverviewViewProps {
  readinessScore: number | null;
  legacyCount: number;
  totalFiles: number;
  tokenMode: "RS256" | "Ed25519" | "ML-DSA-65";
  vaultSuite: string | null;
  hndlCount: number;
  onNav: (id: NavId) => void;
}

const SIZE_COMPARE = [
  { label: "KEM Public Key", classical: "32 B", classicalName: "X25519", pq: "1,216 B", pqName: "X-Wing", ratio: 100, cRatio: 2.6 },
  { label: "Wrapped DEK", classical: "80 B", classicalName: "X25519", pq: "1,168 B", pqName: "X-Wing", ratio: 100, cRatio: 6.8 },
  { label: "Signature", classical: "64 B", classicalName: "Ed25519", pq: "3,309 B", pqName: "ML-DSA-65", ratio: 100, cRatio: 1.9 },
  { label: "Signing Public Key", classical: "32 B", classicalName: "Ed25519", pq: "1,952 B", pqName: "ML-DSA-65", ratio: 100, cRatio: 1.6 },
];

export function OverviewView({
  readinessScore,
  legacyCount,
  totalFiles,
  tokenMode,
  vaultSuite,
  hndlCount,
  onNav,
}: OverviewViewProps) {
  const tokenStatus: PqcStatus = tokenMode === "ML-DSA-65" ? "pq" : "classical";
  const pct = readinessScore ?? 0;
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = readinessScore === null ? circumference : circumference * (1 - pct / 100);
  const ringColor =
    readinessScore === null
      ? "#333333"
      : pct >= 80
      ? "#10b981"
      : pct >= 50
      ? "#c81b1c"
      : "#ef4444";

  const checks = [
    {
      done: tokenMode === "ML-DSA-65",
      title: "Migrate JWT signing to ML-DSA-65",
      detail: "Current mode: " + tokenMode + " · RFC 9964 AKP",
      action: () => onNav("settings"),
      cta: "Configure",
    },
    {
      done: vaultSuite === "V1",
      title: "Initialize hybrid V1 vault identity",
      detail: "X-Wing (0x647A) HPKE + ML-DSA-65 manifest signing",
      action: () => onNav("vault"),
      cta: "Open Vault",
    },
    {
      done: readinessScore !== null,
      title: "Baseline scan transport & repo assets",
      detail: "Compare :8443 hybrid vs :8444 classical and export CBOM 1.7",
      action: () => onNav("scanner"),
      cta: "Run scan",
    },
    {
      done: legacyCount === 0 && totalFiles > 0,
      title: "Migrate legacy C1 files to V1",
      detail: legacyCount > 0 ? `${legacyCount} file(s) exposed on C1` : "Zero files currently on legacy C1",
      action: () => onNav("migration"),
      cta: "Migrate",
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header Row */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="section-label">Cryptographic Posture</p>
          <h1 className="mt-1 text-xl font-semibold tracking-tight text-ink-primary">
            System Readiness &amp; Exposure
          </h1>
          <p className="mt-1 text-xs text-ink-secondary">
            Research console · NIST IR 8547 (deprecate 2030, disallow 2035) · Heuristic score, not a compliance audit.
          </p>
        </div>
        <button type="button" onClick={() => onNav("scanner")} className="btn-primary">
          <ScanSearch className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Run scan</span>
        </button>
      </div>

      {/* KPI Strip (hairline grid, zero fluffy cards) */}
      <div className="grid grid-cols-1 overflow-hidden rounded-lg border border-hairline bg-panel sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-hairline">
        <div className="flex items-center gap-4 border-b border-hairline p-4 lg:border-b-0">
          <svg width="88" height="88" viewBox="0 0 88 88" className="shrink-0" aria-hidden="true">
            <circle cx="44" cy="44" r={radius} fill="none" stroke="#1D222D" strokeWidth="6" />
            <circle
              cx="44"
              cy="44"
              r={radius}
              fill="none"
              stroke={ringColor}
              strokeWidth="6"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              transform="rotate(-90 44 44)"
            />
            <text
              x="44"
              y="47"
              textAnchor="middle"
              className="fill-ink-primary font-mono text-[15px] font-semibold tabular-nums"
            >
              {readinessScore === null ? "—" : `${readinessScore}`}
            </text>
          </svg>
          <div>
            <div className="section-label">Readiness</div>
            <div className="mt-1 text-sm font-medium text-ink-primary">
              {readinessScore === null ? "No scan yet" : `${readinessScore} / 100`}
            </div>
            <div className="mt-1.5">
              <StatusBadge
                status={readinessScore === null ? "unknown" : pct >= 80 ? "pq" : pct >= 50 ? "hybrid" : "weak"}
                detail="heuristic"
              />
            </div>
          </div>
        </div>

        <div className="border-b border-hairline p-4 lg:border-b-0">
          <div className="section-label">Vault Storage</div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums">{totalFiles}</span>
            <span className="text-xs text-ink-muted">file(s)</span>
          </div>
          <div className="mt-2 flex items-center gap-2 text-xs text-ink-secondary">
            <span>Legacy C1:</span>
            <span className={`font-mono font-semibold tabular-nums ${legacyCount > 0 ? "text-amber-300" : "text-emerald-300"}`}>
              {legacyCount}
            </span>
          </div>
        </div>

        <div className="border-b border-hairline p-4 sm:border-b-0">
          <div className="section-label">Auth Token Plane</div>
          <div className="mt-2 font-mono text-lg font-semibold">{tokenMode}</div>
          <div className="mt-2">
            <StatusBadge status={tokenStatus} detail={tokenMode === "ML-DSA-65" ? "4.7 KB" : tokenMode === "RS256" ? "687 B" : "437 B"} />
          </div>
        </div>

        <div className="p-4">
          <div className="section-label">HNDL Exposure</div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className={`font-mono text-2xl font-semibold tabular-nums ${hndlCount > 0 ? "text-red-300" : "text-ink-primary"}`}>
              {hndlCount}
            </span>
            <span className="text-xs text-ink-muted">key-exch flag(s)</span>
          </div>
          <p className="mt-2 text-[11px] text-ink-muted">
            Applies to key establishment only, never signatures.
          </p>
        </div>
      </div>

      {/* Lower Two-Column Engineering Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-5">
        {/* Actionable Migration Checklist */}
        <SpotlightCard className="console-panel lg:col-span-3">
          <div className="flex items-center justify-between border-b border-hairline px-4 py-3">
            <div className="flex items-center gap-2">
              <Shield className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
              <h2 className="text-[13px] font-medium">Readiness Checklist</h2>
            </div>
            <span className="font-mono text-[10px] text-ink-muted tabular-nums">
              {checks.filter((c) => c.done).length}/{checks.length} COMPLETE
            </span>
          </div>
          <div className="divide-y divide-hairline">
            {checks.map((item) => (
              <div key={item.title} className="flex items-center justify-between gap-4 px-4 py-3">
                <div className="flex items-start gap-3">
                  {item.done ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                  ) : (
                    <Circle className="mt-0.5 h-4 w-4 shrink-0 text-ink-muted" aria-hidden="true" />
                  )}
                  <div>
                    <div className={`text-[13px] font-medium ${item.done ? "text-ink-secondary line-through decoration-ink-muted" : "text-ink-primary"}`}>
                      {item.title}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-ink-muted">{item.detail}</div>
                  </div>
                </div>
                <button type="button" onClick={item.action} className="btn-ghost shrink-0 py-1">
                  <span>{item.cta}</span>
                  <ArrowUpRight className="h-3 w-3" aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>
        </SpotlightCard>

        {/* Cryptographic Wire Overhead Matrix (Real TRD §2 Byte Sizes) */}
        <SpotlightCard className="console-panel lg:col-span-2">
          <div className="border-b border-hairline px-4 py-3">
            <h2 className="text-[13px] font-medium">Wire Overhead: C1 vs V1</h2>
            <p className="mt-0.5 font-mono text-[10px] text-ink-muted">Exact object sizes from TRD §2</p>
          </div>
          <div className="space-y-4 p-4">
            {SIZE_COMPARE.map((row) => (
              <div key={row.label} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-ink-secondary">{row.label}</span>
                  <span className="font-mono text-[11px] tabular-nums">
                    <span className="text-amber-300/90">{row.classical}</span>
                    <span className="mx-1.5 text-ink-muted">→</span>
                    <span className="text-blue-300">{row.pq}</span>
                  </span>
                </div>
                <div className="space-y-1">
                  <div className="h-1.5 w-full overflow-hidden bg-well">
                    <div
                      className="h-full bg-amber-400/80"
                      style={{ width: `${Math.max(2, row.cRatio)}%` }}
                    />
                  </div>
                  <div className="h-1.5 w-full overflow-hidden bg-well">
                    <div
                      className="h-full bg-crimson"
                      style={{ width: `${row.ratio}%` }}
                    />
                  </div>
                </div>
              </div>
            ))}
          </div>
        </SpotlightCard>
      </div>
    </div>
  );
}
