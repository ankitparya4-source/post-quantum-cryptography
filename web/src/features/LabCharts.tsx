import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Download } from "lucide-react";

export interface BenchDisplayRow {
  source: "browser" | "server";
  algorithm: string;
  operation: string;
  n: number;
  p50Ms: number;
  p95Ms: number;
  outputBytes: number | null;
}

function exportCsv(filename: string, rows: BenchDisplayRow[]) {
  const header = "source,algorithm,operation,n,p50_ms,p95_ms,output_bytes";
  const lines = rows.map(
    (r) => `${r.source},"${r.algorithm}",${r.operation},${r.n},${r.p50Ms},${r.p95Ms},${r.outputBytes ?? ""}`
  );
  const blob = new Blob([[header, ...lines].join("\n")], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

const TOOLTIP_STYLE = {
  backgroundColor: "#000000",
  borderColor: "rgba(255,255,255,0.24)",
  borderRadius: "0px",
  fontSize: "11px",
  fontFamily: "JetBrains Mono, monospace",
  color: "#FFFFFF",
};

export function LabCharts({ title, rows }: { title: string; rows: BenchDisplayRow[] }) {
  if (rows.length === 0) return null;
  const chartData = rows.map((r) => ({
    label: `${r.algorithm} ${r.operation}`,
    p50Ms: r.p50Ms,
    p95Ms: r.p95Ms,
    outputBytes: r.outputBytes ?? 0,
  }));

  return (
    <div className="console-panel overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-4 py-3">
        <div>
          <h3 className="text-[13px] font-medium text-ink-primary">{title}</h3>
          <span className="font-mono text-[10px] text-ink-muted">
            units: ms &amp; bytes · sample count n per row · warm-up discarded
          </span>
        </div>
        <button
          type="button"
          onClick={() => exportCsv(`${rows[0]!.source}-benchmarks.csv`, rows)}
          className="btn-ghost py-1"
        >
          <Download className="h-3 w-3" aria-hidden="true" />
          <span>Export CSV</span>
        </button>
      </div>

      <div className="grid grid-cols-1 gap-6 p-4 lg:grid-cols-2">
        <div className="h-60 w-full" aria-label={`${title} latency chart`}>
          <p className="section-label mb-2">Latency (p50 / p95 · ms)</p>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} margin={{ top: 6, right: 10, left: 0, bottom: 26 }}>
              <CartesianGrid strokeDasharray="2 4" stroke="#1D222D" vertical={false} />
              <XAxis dataKey="label" stroke="#5E677A" tick={{ fontSize: 10 }} angle={-12} textAnchor="end" />
              <YAxis stroke="#5E677A" tick={{ fontSize: 10 }} unit=" ms" />
              <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: "rgba(255,255,255,0.03)" }} />
              <Legend wrapperStyle={{ fontSize: "11px" }} />
              <Bar dataKey="p50Ms" name="p50 (ms)" fill="#FFFFFF" />
              <Bar dataKey="p95Ms" name="p95 (ms)" fill="#C81B1C" />
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="h-60 w-full" aria-label={`${title} output size chart`}>
          <p className="section-label mb-2">Wire / Output Size (bytes)</p>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} margin={{ top: 6, right: 10, left: 0, bottom: 26 }}>
              <CartesianGrid strokeDasharray="2 4" stroke="#1D222D" vertical={false} />
              <XAxis dataKey="label" stroke="#5E677A" tick={{ fontSize: 10 }} angle={-12} textAnchor="end" />
              <YAxis stroke="#5E677A" tick={{ fontSize: 10 }} unit=" B" />
              <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: "rgba(255,255,255,0.03)" }} />
              <Bar dataKey="outputBytes" name="Output (bytes)" fill="#C81B1C" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Table alternative for accessibility (UI_UX §2) */}
      <div className="overflow-x-auto border-t border-hairline">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-hairline bg-well text-[10px] font-medium uppercase tracking-wider text-ink-muted">
            <tr>
              <th className="px-4 py-2">Source</th>
              <th className="px-4 py-2">Algorithm</th>
              <th className="px-4 py-2">Operation</th>
              <th className="px-4 py-2 text-right">n</th>
              <th className="px-4 py-2 text-right">p50 (ms)</th>
              <th className="px-4 py-2 text-right">p95 (ms)</th>
              <th className="px-4 py-2 text-right">Output (B)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-hairline font-mono tabular-nums">
            {rows.map((r) => (
              <tr key={`${r.source}-${r.algorithm}-${r.operation}`} className="hover:bg-white/[0.02]">
                <td className="px-4 py-2 font-sans text-ink-secondary">{r.source}</td>
                <td className="px-4 py-2 text-ink-primary">{r.algorithm}</td>
                <td className="px-4 py-2 text-ink-secondary">{r.operation}</td>
                <td className="px-4 py-2 text-right text-ink-secondary">{r.n}</td>
                <td className="px-4 py-2 text-right text-ink-primary">{r.p50Ms}</td>
                <td className="px-4 py-2 text-right text-amber-300">{r.p95Ms}</td>
                <td className="px-4 py-2 text-right text-emerald-300">{r.outputBytes ?? "n/a"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
