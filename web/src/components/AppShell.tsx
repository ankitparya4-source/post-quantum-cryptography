import type { ReactNode } from "react";
import {
  Activity,
  FileLock2,
  FlaskConical,
  Lock,
  LogOut,
  RefreshCw,
  ScanSearch,
  Settings,
  Unlock,
} from "lucide-react";
import { BrandMark } from "./BrandMark";
import { CrimsonFieldCanvas } from "./CrimsonFieldCanvas";
import { Noise } from "./reactbits";
import { StatusBadge, type PqcStatus } from "./StatusBadge";

export type NavId = "overview" | "vault" | "migration" | "scanner" | "lab" | "settings";

interface AppShellProps {
  nav: NavId;
  onNav: (id: NavId) => void;
  onGoLanding: () => void;
  tokenMode: "RS256" | "Ed25519" | "ML-DSA-65";
  vaultSuite: string | null;
  vaultFpr: string | null;
  userEmail: string | null;
  userRole: "user" | "admin";
  legacyCount: number;
  onLogout: () => void;
  announcement: string;
  children: ReactNode;
}

const NAV_GROUPS: Array<{
  label: string;
  items: Array<{ id: NavId; label: string; Icon: typeof Activity }>;
}> = [
  {
    label: "Posture",
    items: [
      { id: "overview", label: "Overview", Icon: Activity },
      { id: "scanner", label: "Scanner", Icon: ScanSearch },
    ],
  },
  {
    label: "Cryptography",
    items: [
      { id: "vault", label: "Vault", Icon: FileLock2 },
      { id: "migration", label: "Migration", Icon: RefreshCw },
    ],
  },
  {
    label: "Assurance",
    items: [
      { id: "lab", label: "Lab", Icon: FlaskConical },
      { id: "settings", label: "Policy", Icon: Settings },
    ],
  },
];

const TITLES: Record<NavId, { section: string; page: string }> = {
  overview: { section: "Posture", page: "Overview" },
  scanner: { section: "Posture", page: "Scanner & CBOM" },
  vault: { section: "Cryptography", page: "E2EE Vault" },
  migration: { section: "Cryptography", page: "Suite Migration" },
  lab: { section: "Assurance", page: "Benchmark Lab" },
  settings: { section: "Assurance", page: "Access & Policy" },
};

export function AppShell({
  nav,
  onNav,
  onGoLanding,
  tokenMode,
  vaultSuite,
  vaultFpr,
  userEmail,
  userRole,
  legacyCount,
  onLogout,
  announcement,
  children,
}: AppShellProps) {
  const tokenStatus: PqcStatus = tokenMode === "ML-DSA-65" ? "pq" : "classical";
  const crumb = TITLES[nav];

  return (
    <div className="relative flex min-h-screen bg-black text-white">
      <CrimsonFieldCanvas subtle />
      <Noise patternAlpha={7} patternRefreshInterval={4} />

      <div role="status" aria-live="polite" className="sr-only">
        {announcement}
      </div>

      {/* Left Architectural Rail */}
      <aside className="relative z-10 hidden w-56 shrink-0 flex-col border-r border-hairline bg-black/85 backdrop-blur-md md:flex">
        <button
          type="button"
          onClick={onGoLanding}
          className="flex h-14 items-center gap-3 border-b border-hairline px-5 text-left transition-colors hover:bg-white/[0.03]"
          title="Return to overview landing"
        >
          <BrandMark className="h-6 w-6 text-white" />
          <div className="leading-none">
            <div className="font-display text-[14px] font-bold tracking-[-0.02em]">LATTICE</div>
            <div className="mt-0.5 font-mono text-[9px] uppercase tracking-[0.18em] text-ink-muted">
              PQC System
            </div>
          </div>
        </button>

        <nav aria-label="Main navigation" className="flex-1 space-y-7 px-3 py-6">
          {NAV_GROUPS.map((group) => (
            <div key={group.label} className="space-y-1">
              <div className="section-label px-2.5 pb-1.5">{group.label}</div>
              {group.items.map(({ id, label, Icon }) => {
                const active = nav === id;
                const badgeCount = id === "migration" && legacyCount > 0 ? legacyCount : null;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => onNav(id)}
                    className={`group relative flex w-full items-center justify-between px-2.5 py-2 text-left font-mono text-[12px] transition-colors ${
                      active
                        ? "bg-white/[0.06] font-medium text-white"
                        : "text-ink-muted hover:text-white"
                    }`}
                  >
                    {active ? (
                      <span
                        className="absolute bottom-0 left-0 top-0 w-[2px] bg-crimson"
                        aria-hidden="true"
                      />
                    ) : null}
                    <span className="flex items-center gap-2.5">
                      <Icon
                        className={`h-3.5 w-3.5 shrink-0 ${
                          active ? "text-crimson" : "text-ink-muted group-hover:text-white"
                        }`}
                        aria-hidden="true"
                      />
                      <span>{label}</span>
                    </span>
                    {badgeCount !== null ? (
                      <span className="bg-crimson px-1.5 py-px font-mono text-[10px] font-medium text-white tabular-nums">
                        {badgeCount}
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="border-t border-hairline p-3.5 space-y-2">
          <div className="border border-hairline bg-well p-2.5 space-y-1.5">
            <div className="flex items-center justify-between text-[10px] font-mono uppercase">
              <span className="flex items-center gap-1.5 text-ink-secondary">
                {vaultSuite ? (
                  <Unlock className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                ) : (
                  <Lock className="h-3 w-3 text-amber-400" aria-hidden="true" />
                )}
                <span>{vaultSuite ? `Vault ${vaultSuite}` : "Sealed"}</span>
              </span>
              <span className="text-ink-muted">{vaultSuite ? "live" : "locked"}</span>
            </div>
            {vaultFpr ? (
              <div className="truncate font-mono text-[10px] text-ink-muted" title={vaultFpr}>
                {vaultFpr.slice(0, 12)}…{vaultFpr.slice(-8)}
              </div>
            ) : null}
          </div>
          <div className="flex items-center justify-between px-0.5 font-mono text-[9px] uppercase tracking-[0.14em] text-ink-muted">
            <span>FIPS 203/204</span>
            <span>RFC 9180</span>
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="relative z-10 flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 shrink-0 items-center justify-between gap-4 border-b border-hairline bg-black/85 px-6 backdrop-blur-md">
          <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.14em]">
            <button type="button" onClick={onGoLanding} className="md:hidden">
              <BrandMark className="h-5 w-5 text-white" />
            </button>
            <span className="text-ink-muted">{crumb.section}</span>
            <span className="text-crimson">/</span>
            <span className="text-white">{crumb.page}</span>
          </div>

          <div className="flex items-center gap-2.5">
            <span className="hidden items-center gap-2 border border-hairline bg-well px-2.5 py-1 font-mono text-[10px] text-ink-secondary lg:inline-flex">
              <span className="h-1.5 w-1.5 bg-blue-400" aria-hidden="true" />
              <span>:8443 X25519MLKEM768</span>
              <span className="text-hairline-strong">|</span>
              <span className="text-amber-300">:8444 X25519</span>
            </span>

            <StatusBadge status={tokenStatus} detail={tokenMode} />

            {userEmail ? (
              <button
                type="button"
                onClick={onLogout}
                title="Sign out and lock vault"
                className="inline-flex items-center gap-1.5 border border-hairline bg-well px-2.5 py-1 font-mono text-[10px] text-ink-secondary transition-colors hover:border-crimson hover:text-white"
              >
                <span className="max-w-[130px] truncate">{userEmail}</span>
                <span className="text-crimson uppercase">{userRole}</span>
                <LogOut className="h-3 w-3" aria-hidden="true" />
              </button>
            ) : (
              <button type="button" onClick={() => onNav("settings")} className="btn-primary py-1.5 text-[12px]">
                Sign in
              </button>
            )}
          </div>
        </header>

        {/* Mobile Nav Strip */}
        <nav
          aria-label="Mobile navigation"
          className="flex gap-1 overflow-x-auto border-b border-hairline bg-black/90 px-3 py-2 md:hidden"
        >
          {NAV_GROUPS.flatMap((g) => g.items).map(({ id, label }) => (
            <button
              key={id}
              type="button"
              onClick={() => onNav(id)}
              className={`shrink-0 border px-2.5 py-1 font-mono text-[11px] uppercase ${
                nav === id ? "border-crimson bg-crimson/15 text-white" : "border-transparent text-ink-muted"
              }`}
            >
              {label}
            </button>
          ))}
        </nav>

        <main className="bg-grid-surface flex-1 px-6 py-7 lg:px-10">
          <div className="mx-auto max-w-[1160px] space-y-6">{children}</div>
        </main>
      </div>
    </div>
  );
}
