import { Activity, Cpu, RefreshCw } from "lucide-react";
import { LabCharts, type BenchDisplayRow } from "./LabCharts";

interface LabViewProps {
  benchIter: number;
  setBenchIter: (n: number) => void;
  browserBenchRows: BenchDisplayRow[];
  serverBenchRows: BenchDisplayRow[];
  serverBenchEnv: string | null;
  telemetryRows: any[];
  telemetryState: "connecting" | "live" | "stale";
  telemetryTime: string;
  userRole: "user" | "admin";
  busy: boolean;
  onBrowserBench: () => void;
  onServerBench: () => void;
  onRefreshTelemetry: () => void;
}

export function LabView(props: LabViewProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="section-label">Empirical Measurement · F3 &amp; F18</p>
          <h1 className="mt-1 text-xl font-semibold tracking-tight">Benchmark Lab &amp; Telemetry</h1>
          <p className="mt-1 text-xs text-ink-secondary">
            Browser and server measurements are isolated. Never compare latencies across unequal NIST security categories.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-2 rounded-md border border-hairline bg-well px-2.5 py-1 text-xs text-ink-secondary">
            <span className="font-mono text-[10px] uppercase text-ink-muted">n=</span>
            <input
              type="number"
              min={1}
              max={50}
              value={props.benchIter}
              onChange={(e) => props.setBenchIter(Number(e.target.value))}
              className="w-12 bg-transparent font-mono text-xs text-ink-primary focus:outline-none tabular-nums"
            />
          </label>
          <button type="button" disabled={props.busy} onClick={props.onBrowserBench} className="btn-accent">
            <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Run Browser</span>
          </button>
          <button
            type="button"
            disabled={props.busy || props.userRole !== "admin"}
            onClick={props.onServerBench}
            className="btn-ghost"
            title={props.userRole !== "admin" ? "Admin role required" : "Run server benchmark"}
          >
            <Activity className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Run Server (admin)</span>
          </button>
        </div>
      </div>

      {props.browserBenchRows.length === 0 && props.serverBenchRows.length === 0 ? (
        <div className="console-panel px-6 py-12 text-center">
          <Cpu className="mx-auto h-6 w-6 text-ink-muted/60" aria-hidden="true" />
          <p className="mt-2 text-sm text-ink-secondary">Run a benchmark to populate charts</p>
          <p className="mt-0.5 text-xs text-ink-muted">
            Browser runs execute inside an isolated Web Worker (X-Wing, ML-DSA-65, X25519, Ed25519).
          </p>
        </div>
      ) : null}

      <LabCharts title="Browser Runtime (source: browser)" rows={props.browserBenchRows} />

      {props.serverBenchEnv ? (
        <div className="rounded-md border border-hairline bg-well px-3 py-2 font-mono text-[11px] text-ink-secondary">
          env: {props.serverBenchEnv}
        </div>
      ) : null}
      <LabCharts title="Server Runtime (source: server)" rows={props.serverBenchRows} />

      {/* Live Passive Telemetry */}
      <div className="console-panel overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-4 py-3">
          <div className="flex items-center gap-2">
            <Activity className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
            <h2 className="text-[13px] font-medium">Passive Telemetry Feed</h2>
          </div>
          <div className="flex items-center gap-2 font-mono text-[11px]">
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                props.telemetryState === "live"
                  ? "bg-emerald-400"
                  : props.telemetryState === "stale"
                  ? "bg-amber-400"
                  : "bg-zinc-500"
              }`}
              aria-hidden="true"
            />
            <span className="text-ink-secondary">
              {props.telemetryState === "live"
                ? `Live · ${props.telemetryTime}`
                : props.telemetryState === "stale"
                ? `Stale since ${props.telemetryTime || "--:--"}`
                : "Connecting…"}
            </span>
            <button type="button" onClick={props.onRefreshTelemetry} className="btn-ghost py-1">
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
            </button>
          </div>
        </div>
        {props.telemetryRows.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-ink-muted">
            No telemetry events yet. Sign in to record and view non-PII timing aggregates.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-hairline bg-well text-[10px] font-medium uppercase tracking-wider text-ink-muted">
                <tr>
                  <th className="px-4 py-2">Source</th>
                  <th className="px-4 py-2">Op</th>
                  <th className="px-4 py-2">Algorithm</th>
                  <th className="px-4 py-2 text-right">Samples</th>
                  <th className="px-4 py-2 text-right">p95 (ms)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline font-mono tabular-nums">
                {props.telemetryRows.map((t, idx) => (
                  <tr key={`${t.source}-${t.op}-${t.alg}-${idx}`} className="hover:bg-white/[0.02]">
                    <td className="px-4 py-2 font-sans text-ink-secondary">{t.source}</td>
                    <td className="px-4 py-2 text-ink-primary">{t.op}</td>
                    <td className="px-4 py-2 text-ink-primary">{t.alg}</td>
                    <td className="px-4 py-2 text-right text-ink-secondary">{t.count}</td>
                    <td className="px-4 py-2 text-right text-ink-primary">{t.p95_ms}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
