import { AlertTriangle, ArrowRight, CheckCircle2, RefreshCw, ShieldCheck } from "lucide-react";
import { SpotlightCard } from "../components/reactbits";
import { StatusBadge } from "../components/StatusBadge";
import type { VaultFileRow } from "./VaultView";

interface MigrationViewProps {
  legacyFiles: VaultFileRow[];
  migrationMode: "re-wrap" | "re-encrypt";
  setMigrationMode: (m: "re-wrap" | "re-encrypt") => void;
  legacyPassphrase: string;
  setLegacyPassphrase: (v: string) => void;
  hasLegacyKey: boolean;
  hasTargetKey: boolean;
  migrationLog: Array<{ fileId: string; status: string; detail: string }>;
  busy: boolean;
  onLoadLegacyKey: () => void;
  onRunMigration: () => void;
}

const STEPS = ["Fetch", "Verify & Unwrap", "Transform", "Upload v+1", "Purge Legacy"];

export function MigrationView(props: MigrationViewProps) {
  return (
    <div className="space-y-6">
      <div>
        <p className="section-label">Crypto Agility · A1</p>
        <h1 className="mt-1 text-xl font-semibold tracking-tight">Suite Migration (C1 → V1)</h1>
        <p className="mt-1 text-xs text-ink-secondary">
          Client-driven resumable upgrade from classical DHKEM-X25519 + Ed25519 to hybrid X-Wing + ML-DSA-65.
        </p>
      </div>

      {/* Mode Selection Cards */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <SpotlightCard
          className={`console-panel transition-colors ${
            props.migrationMode === "re-wrap"
              ? "border-amber-500/60 bg-amber-500/[0.04]"
              : "hover:border-hairline-strong"
          }`}
          spotlightColor="rgba(245, 158, 11, 0.14)"
        >
          <button
            type="button"
            onClick={() => props.setMigrationMode("re-wrap")}
            className="h-full w-full p-4 text-left"
          >
            <div className="flex items-center justify-between">
              <span className="text-sm font-semibold">Re-wrap Envelope</span>
              <StatusBadge status="classical" detail="fast" />
            </div>
            <p className="mt-2 text-xs leading-relaxed text-ink-secondary">
              Wraps the <strong className="text-ink-primary">same DEK</strong> under X-Wing and re-signs the manifest with ML-DSA-65. Chunks remain untouched (tracked via <code className="font-mono text-[11px]">content_suite</code>).
            </p>
            <div className="mt-3 flex items-center gap-1.5 text-[11px] text-amber-300">
              <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Does NOT protect already-harvested ciphertext</span>
            </div>
          </button>
        </SpotlightCard>

        <SpotlightCard
          className={`console-panel transition-colors ${
            props.migrationMode === "re-encrypt"
              ? "border-crimson bg-crimson/[0.07]"
              : "hover:border-hairline-strong"
          }`}
        >
          <button
            type="button"
            onClick={() => props.setMigrationMode("re-encrypt")}
            className="h-full w-full p-4 text-left"
          >
            <div className="flex items-center justify-between">
              <span className="text-sm font-semibold">Full Re-encrypt</span>
              <StatusBadge status="hybrid" detail="recommended" />
            </div>
            <p className="mt-2 text-xs leading-relaxed text-ink-secondary">
              Generates a <strong className="text-ink-primary">fresh 256-bit DEK</strong>, re-encrypts every 1 MiB chunk and metadata blob into <code className="font-mono text-[11px]">version + 1</code>, then purges legacy chunks after commit.
            </p>
            <div className="mt-3 flex items-center gap-1.5 text-[11px] text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Protects future captures (old captured copies stay exposed)</span>
            </div>
          </button>
        </SpotlightCard>
      </div>

      {/* Pipeline Visualizer */}
      <div className="console-panel px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-ink-secondary">
          {STEPS.map((step, i) => (
            <div key={step} className="flex items-center gap-2">
              <span className="inline-flex h-5 w-5 items-center justify-center rounded border border-hairline-strong bg-well text-[10px] text-ink-muted">
                {i + 1}
              </span>
              <span className={props.migrationMode === "re-wrap" && i === 4 ? "text-ink-muted line-through" : ""}>
                {step}
              </span>
              {i < STEPS.length - 1 ? (
                <ArrowRight className="hidden h-3 w-3 text-ink-muted sm:block" aria-hidden="true" />
              ) : null}
            </div>
          ))}
        </div>
      </div>

      {/* Execution Panel */}
      <div className="console-panel">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-4 py-3">
          <div className="flex items-center gap-2">
            <RefreshCw className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
            <h2 className="text-[13px] font-medium">Migration Queue</h2>
            <span className="rounded bg-well px-1.5 py-0.5 font-mono text-[10px] text-ink-muted tabular-nums">
              {props.legacyFiles.length} legacy C1
            </span>
          </div>
          <div className="flex items-center gap-2 text-[11px] font-mono">
            <span className={props.hasLegacyKey ? "text-emerald-300" : "text-ink-muted"}>
              C1: {props.hasLegacyKey ? "ready" : "missing"}
            </span>
            <span className="text-hairline-strong">/</span>
            <span className={props.hasTargetKey ? "text-emerald-300" : "text-ink-muted"}>
              V1: {props.hasTargetKey ? "ready" : "missing"}
            </span>
          </div>
        </div>

        <div className="space-y-4 p-4">
          {props.legacyFiles.length === 0 ? (
            <div className="py-10 text-center">
              <CheckCircle2 className="mx-auto h-6 w-6 text-emerald-400/70" aria-hidden="true" />
              <p className="mt-2 text-sm text-ink-primary">Nothing to migrate</p>
              <p className="mt-0.5 text-xs text-ink-muted">Zero active files are stored under legacy suite C1.</p>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap gap-2.5">
                <input
                  type="password"
                  value={props.legacyPassphrase}
                  onChange={(e) => props.setLegacyPassphrase(e.target.value)}
                  placeholder="Legacy C1 passphrase (if loading source key)"
                  className="console-input min-w-[240px] flex-1"
                />
                <button type="button" disabled={props.busy} onClick={props.onLoadLegacyKey} className="btn-ghost">
                  Load C1 Key
                </button>
                <button type="button" disabled={props.busy} onClick={props.onRunMigration} className="btn-primary">
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Run {props.migrationMode}</span>
                </button>
              </div>

              <div className="divide-y divide-hairline rounded-md border border-hairline bg-well">
                {props.legacyFiles.map((f) => {
                  const log = props.migrationLog.find((l) => l.fileId === f.file_id);
                  return (
                    <div key={f.file_id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-xs">
                      <span className="font-mono text-ink-primary">{f.file_id.slice(0, 14)}…</span>
                      <span className="font-mono text-[11px] text-ink-secondary">
                        {log ? `${log.status.toUpperCase()} · ${log.detail}` : `v${f.current_version}/r${f.latest_revision} · pending`}
                      </span>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
