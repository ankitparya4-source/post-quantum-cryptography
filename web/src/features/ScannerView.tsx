import { useState } from "react";
import { ChevronDown, ChevronUp, Download, GitCompare, ScanSearch } from "lucide-react";
import { StatusBadge, type PqcStatus } from "../components/StatusBadge";
import type { CbomDiffResult } from "./cbomDiff";

interface ScannerViewProps {
  scanType: "tls" | "jwks" | "repo";
  setScanType: (t: "tls" | "jwks" | "repo") => void;
  scanTarget: string;
  setScanTarget: (v: string) => void;
  repoZip: File | null;
  setRepoZip: (f: File | null) => void;
  authorized: boolean;
  setAuthorized: (v: boolean) => void;
  lifetimeY: number;
  setLifetimeY: (v: number) => void;
  migrationY: number;
  setMigrationY: (v: number) => void;
  horizonY: number;
  setHorizonY: (v: number) => void;
  scanResult: any | null;
  cbomDiff: CbomDiffResult | null;
  busy: boolean;
  onRunScan: (e: React.FormEvent) => void;
  onDownloadCbom: () => void;
  onBaselineDiff: (f: File | null) => void;
}

function statusForClass(cls: string): PqcStatus {
  if (cls === "hybrid") return "hybrid";
  if (cls === "pqc" || cls === "symmetric_ok") return "pq";
  if (cls === "quantum_vulnerable") return "classical";
  if (cls === "classically_weak") return "weak";
  return "unknown";
}

export function ScannerView(props: ScannerViewProps) {
  const [showAssumptions, setShowAssumptions] = useState(true);
  const [filterCls, setFilterCls] = useState<string>("all");

  const hndlSum = props.lifetimeY + props.migrationY;
  const hndlExposed = hndlSum > props.horizonY;

  const findings: any[] = props.scanResult?.findings ?? [];
  const filteredFindings =
    filterCls === "all"
      ? findings
      : filterCls === "hndl"
      ? findings.filter((f) => f.hndl)
      : findings.filter((f) => f.class === filterCls);

  return (
    <div className="space-y-6">
      <div>
        <p className="section-label">Discovery &amp; Inventory · CycloneDX 1.7</p>
        <h1 className="mt-1 text-xl font-semibold tracking-tight">Crypto Scanner &amp; CBOM</h1>
        <p className="mt-1 text-xs text-ink-secondary">
          SSRF-hardened TLS 1.3 group probe, JWKS key analyzer, and AST-safe Python repository archive scanner.
        </p>
      </div>

      {/* Command Target Bar */}
      <form onSubmit={props.onRunScan} className="console-panel overflow-hidden">
        <div className="space-y-4 p-4">
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="inline-flex rounded-md border border-hairline bg-well p-0.5 text-xs">
              {(["tls", "jwks", "repo"] as const).map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => props.setScanType(t)}
                  className={`rounded px-3 py-1.5 font-mono uppercase tracking-wider transition-colors ${
                    props.scanType === t
                      ? "bg-white/10 font-medium text-ink-primary"
                      : "text-ink-muted hover:text-ink-secondary"
                  }`}
                >
                  {t}
                </button>
              ))}
            </div>

            {props.scanType === "repo" ? (
              <label className="console-input flex flex-1 cursor-pointer items-center justify-between text-xs">
                <span className={props.repoZip ? "font-mono text-ink-primary" : "text-ink-muted"}>
                  {props.repoZip ? props.repoZip.name : "Choose Python repository .zip archive (max 20 MiB)"}
                </span>
                <span className="font-mono text-[10px] uppercase text-blue-400">Browse</span>
                <input
                  type="file"
                  accept=".zip"
                  className="sr-only"
                  onChange={(e) => props.setRepoZip(e.target.files?.[0] ?? null)}
                />
              </label>
            ) : (
              <input
                type="text"
                value={props.scanTarget}
                onChange={(e) => props.setScanTarget(e.target.value)}
                aria-label="Scan target"
                placeholder="https://example.com:443"
                className="console-input min-w-[240px] flex-1 font-mono text-xs"
              />
            )}

            <button type="submit" disabled={props.busy} className="btn-primary">
              <ScanSearch className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{props.busy ? "Scanning…" : "Run Scan"}</span>
            </button>
          </div>

          {props.scanType !== "repo" ? (
            <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
              <label className="flex items-center gap-2 text-ink-secondary">
                <input
                  type="checkbox"
                  checked={props.authorized}
                  onChange={(e) => props.setAuthorized(e.target.checked)}
                />
                <span>I am authorized to scan this target</span>
              </label>
              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                <span className="text-ink-muted">Self-scan presets:</span>
                <button
                  type="button"
                  onClick={() => {
                    props.setScanType("tls");
                    props.setScanTarget("localhost:8443");
                  }}
                  className="rounded border border-hairline bg-well px-2 py-0.5 text-blue-300 hover:border-blue-500/40"
                >
                  :8443 hybrid
                </button>
                <button
                  type="button"
                  onClick={() => {
                    props.setScanType("tls");
                    props.setScanTarget("localhost:8444");
                  }}
                  className="rounded border border-hairline bg-well px-2 py-0.5 text-amber-300 hover:border-amber-500/40"
                >
                  :8444 classical
                </button>
                <button
                  type="button"
                  onClick={() => {
                    props.setScanType("jwks");
                    props.setScanTarget("https://localhost:8443/.well-known/jwks.json");
                  }}
                  className="rounded border border-hairline bg-well px-2 py-0.5 text-ink-secondary hover:border-hairline-strong"
                >
                  JWKS endpoint
                </button>
              </div>
            </div>
          ) : null}
        </div>

        {/* Collapsible HNDL Assumptions Drawer */}
        <div className="border-t border-hairline bg-well/60">
          <button
            type="button"
            onClick={() => setShowAssumptions((v) => !v)}
            className="flex w-full items-center justify-between px-4 py-2 text-xs text-ink-secondary hover:text-ink-primary"
          >
            <span className="flex items-center gap-2 font-mono text-[11px]">
              <span>HNDL Triage Model:</span>
              <span className="text-ink-primary tabular-nums">
                {props.lifetimeY}y + {props.migrationY}y = {hndlSum}y {hndlExposed ? ">" : "≤"} {props.horizonY}y
              </span>
              <span
                className={`rounded px-1.5 py-px text-[9px] uppercase ${
                  hndlExposed
                    ? "bg-red-500/15 text-red-300"
                    : "bg-emerald-500/15 text-emerald-300"
                }`}
              >
                {hndlExposed ? "flagged" : "within horizon"}
              </span>
            </span>
            {showAssumptions ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </button>
          {showAssumptions ? (
            <div className="grid grid-cols-1 gap-4 border-t border-hairline px-4 py-3 text-xs sm:grid-cols-3">
              <label className="space-y-1">
                <span className="section-label">Data Lifetime (years)</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={props.lifetimeY}
                  onChange={(e) => props.setLifetimeY(Number(e.target.value))}
                  className="console-input w-full py-1 font-mono text-xs tabular-nums"
                />
              </label>
              <label className="space-y-1">
                <span className="section-label">Migration Time (years)</span>
                <input
                  type="number"
                  min={0}
                  max={50}
                  value={props.migrationY}
                  onChange={(e) => props.setMigrationY(Number(e.target.value))}
                  className="console-input w-full py-1 font-mono text-xs tabular-nums"
                />
              </label>
              <label className="space-y-1">
                <span className="section-label">CRQC Horizon Input (years)</span>
                <input
                  type="number"
                  min={1}
                  max={100}
                  value={props.horizonY}
                  onChange={(e) => props.setHorizonY(Number(e.target.value))}
                  className="console-input w-full py-1 font-mono text-xs tabular-nums"
                />
              </label>
            </div>
          ) : null}
        </div>
      </form>

      {/* Results Table */}
      {props.scanResult ? (
        <div className="console-panel overflow-hidden">
          {/* Summary Strip */}
          <div className="grid grid-cols-2 divide-x divide-hairline border-b border-hairline bg-well sm:grid-cols-5">
            {[
              { label: "Readiness", value: props.scanResult.summary.readiness_score ?? "—", cls: "text-ink-primary" },
              { label: "Vulnerable", value: props.scanResult.summary.counts.quantum_vulnerable, cls: "text-amber-300" },
              { label: "Weak", value: props.scanResult.summary.counts.classically_weak, cls: "text-red-300" },
              { label: "HNDL", value: props.scanResult.summary.counts.hndl, cls: "text-red-300" },
              { label: "Untested", value: props.scanResult.summary.counts.untested, cls: "text-zinc-400" },
            ].map((m) => (
              <div key={m.label} className="px-4 py-3">
                <div className="section-label">{m.label}</div>
                <div className={`mt-1 font-mono text-lg font-semibold tabular-nums ${m.cls}`}>{m.value}</div>
              </div>
            ))}
          </div>

          {/* Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-4 py-2.5">
            <div className="flex flex-wrap gap-1 text-[11px]">
              {["all", "quantum_vulnerable", "classically_weak", "hndl", "hybrid", "pqc"].map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setFilterCls(f)}
                  className={`rounded px-2 py-0.5 font-mono transition-colors ${
                    filterCls === f
                      ? "bg-white/10 text-ink-primary"
                      : "text-ink-muted hover:text-ink-secondary"
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-2">
              <label className="btn-ghost cursor-pointer py-1">
                <GitCompare className="h-3 w-3" aria-hidden="true" />
                <span>Compare baseline</span>
                <input
                  type="file"
                  accept=".json"
                  className="sr-only"
                  onChange={(e) => props.onBaselineDiff(e.target.files?.[0] ?? null)}
                />
              </label>
              <button type="button" onClick={props.onDownloadCbom} className="btn-ghost py-1">
                <Download className="h-3 w-3" aria-hidden="true" />
                <span>CBOM 1.7</span>
              </button>
            </div>
          </div>

          {props.cbomDiff ? (
            <div className="flex flex-wrap gap-3 border-b border-hairline bg-well/60 px-4 py-2 font-mono text-[11px]">
              <span className="text-red-300">+{props.cbomDiff.added.length} NEW</span>
              <span className="text-ink-secondary">={props.cbomDiff.existing.length} EXISTING</span>
              <span className="text-emerald-300">-{props.cbomDiff.resolved.length} RESOLVED</span>
            </div>
          ) : null}

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-hairline bg-well text-[10px] font-medium uppercase tracking-wider text-ink-muted">
                <tr>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Algorithm</th>
                  <th className="px-4 py-2">Location</th>
                  <th className="px-4 py-2 text-right">HNDL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline">
                {filteredFindings.map((f, idx) => (
                  <tr key={`${f.location}-${idx}`} className="hover:bg-white/[0.02]">
                    <td className="px-4 py-2.5">
                      <StatusBadge status={f.untested ? "unknown" : statusForClass(f.class)} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-ink-primary">{f.algorithm}</td>
                    <td className="px-4 py-2.5 font-mono text-ink-secondary">{f.location}</td>
                    <td className="px-4 py-2.5 text-right font-mono">
                      {f.hndl ? (
                        <span className="rounded bg-red-500/15 px-1.5 py-0.5 text-[10px] text-red-300">
                          EXPOSED
                        </span>
                      ) : (
                        <span className="text-ink-muted">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}
    </div>
  );
}
