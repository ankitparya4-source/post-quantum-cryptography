import { AlertTriangle, HelpCircle, Layers, ShieldAlert, ShieldCheck } from "lucide-react";

export type PqcStatus = "hybrid" | "pq" | "classical" | "weak" | "unknown";

const CONFIG: Record<
  PqcStatus,
  { label: string; dot: string; classes: string; Icon: typeof ShieldCheck }
> = {
  hybrid: {
    label: "Hybrid",
    dot: "bg-blue-400",
    classes: "border-blue-400/40 bg-blue-500/10 text-blue-200",
    Icon: Layers,
  },
  pq: {
    label: "PQ",
    dot: "bg-emerald-400",
    classes: "border-emerald-400/40 bg-emerald-500/10 text-emerald-200",
    Icon: ShieldCheck,
  },
  classical: {
    label: "Classical",
    dot: "bg-amber-400",
    classes: "border-amber-400/40 bg-amber-500/10 text-amber-200",
    Icon: AlertTriangle,
  },
  weak: {
    label: "Weak",
    dot: "bg-crimson",
    classes: "border-crimson/60 bg-crimson/15 text-red-200",
    Icon: ShieldAlert,
  },
  unknown: {
    label: "Untested",
    dot: "bg-zinc-500",
    classes: "border-white/20 bg-white/[0.04] text-ink-muted",
    Icon: HelpCircle,
  },
};

export function StatusBadge({ status, detail }: { status: PqcStatus; detail?: string }) {
  const { label, dot, classes, Icon } = CONFIG[status];
  return (
    <span
      className={`inline-flex items-center gap-1.5 border px-2 py-0.5 font-mono text-[10px] uppercase tracking-[0.08em] leading-4 ${classes}`}
    >
      <span className={`h-1.5 w-1.5 ${dot}`} aria-hidden="true" />
      <Icon className="h-3 w-3 shrink-0 opacity-85" aria-hidden="true" />
      <span>{label}</span>
      {detail ? <span className="opacity-75">{detail}</span> : null}
    </span>
  );
}
