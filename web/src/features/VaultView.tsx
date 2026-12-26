import { useState } from "react";
import {
  Check,
  Copy,
  Download,
  FileLock2,
  KeyRound,
  Share2,
  Trash2,
  Upload,
} from "lucide-react";
import { DecryptedText } from "../components/reactbits";
import { StatusBadge } from "../components/StatusBadge";
import type { SuiteId, VaultIdentity } from "../crypto";

export interface VaultFileRow {
  file_id: string;
  owner_id: string;
  suite: SuiteId;
  current_version: number;
  latest_revision: number;
  chunk_count: number;
  recipient_count: number;
}

export interface VaultFileDetail {
  file_id: string;
  owner_id: string;
  version: number;
  revision: number;
  etag: string;
  manifest: {
    suite: SuiteId;
    content_suite?: SuiteId;
    owner_fpr: string;
    chunks: string[];
    recipients: Array<{ fpr: string; wrapped_dek: string }>;
  };
}

interface VaultViewProps {
  vaultIdentity: VaultIdentity | null;
  keyAction: "generate" | "unlock" | "recover";
  setKeyAction: (a: "generate" | "unlock" | "recover") => void;
  keySuite: SuiteId;
  setKeySuite: (s: SuiteId) => void;
  passphrase: string;
  setPassphrase: (v: string) => void;
  recoveryInput: string;
  setRecoveryInput: (v: string) => void;
  recoveryCode: string | null;
  savedRecovery: boolean;
  setSavedRecovery: (v: boolean) => void;
  files: VaultFileRow[];
  selectedDetail: VaultFileDetail | null;
  selectedFile: File | null;
  setSelectedFile: (f: File | null) => void;
  shareFileId: string;
  setShareFileId: (v: string) => void;
  shareUserId: string;
  setShareUserId: (v: string) => void;
  pendingKeyChange: { userId: string; newFpr: string; message: string } | null;
  busy: boolean;
  onGenerateKeys: () => void;
  onUnlockKeys: () => void;
  onRecoverKeys: () => void;
  onSelectFileRow: (fileId: string) => void;
  onUpload: () => void;
  onDownload: (fileId: string) => void;
  onDelete: (fileId: string) => void;
  onShare: (confirmNewFpr?: string) => void;
  onRevokeRecipient: (fileId: string, fpr: string) => void;
}

function formatCodeGroups(hex: string): string[] {
  return hex.match(/.{1,4}/g) ?? [hex];
}

export function VaultView(props: VaultViewProps) {
  const [dragging, setDragging] = useState(false);
  const [copied, setCopied] = useState(false);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [search, setSearch] = useState("");

  const filtered = props.files.filter((f) =>
    f.file_id.toLowerCase().includes(search.trim().toLowerCase())
  );
  const inspected = props.files.find((f) => f.file_id === (activeId ?? props.shareFileId)) ?? null;

  async function copyRecovery() {
    if (!props.recoveryCode) return;
    await navigator.clipboard.writeText(props.recoveryCode).catch(() => undefined);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="section-label">Client-Side Cryptography</p>
          <h1 className="mt-1 text-xl font-semibold tracking-tight">End-to-End Encrypted Vault</h1>
          <p className="mt-1 text-xs text-ink-secondary">
            Zero-knowledge storage: keys, 1 MiB AES-256-GCM chunks, and ML-DSA-65 manifests stay inside your Web Worker.
          </p>
        </div>
        {props.vaultIdentity ? (
          <StatusBadge
            status={props.vaultIdentity.suite === "V1" ? "hybrid" : "classical"}
            detail={`unlocked · ${props.vaultIdentity.suite}`}
          />
        ) : (
          <StatusBadge status="unknown" detail="locked" />
        )}
      </div>

      {/* Key Setup Panel */}
      <div className="console-panel">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-4 py-3">
          <div className="flex items-center gap-2">
            <KeyRound className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
            <h2 className="text-[13px] font-medium">Identity &amp; Key Protection</h2>
            <span className="font-mono text-[10px] text-ink-muted">Argon2id 64 MiB · t=3</span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex border border-hairline bg-well p-0.5 text-[10px] font-mono uppercase">
              {(["generate", "unlock", "recover"] as const).map((a) => (
                <button
                  key={a}
                  type="button"
                  onClick={() => props.setKeyAction(a)}
                  className={`px-2.5 py-1 transition-colors ${
                    props.keyAction === a
                      ? "bg-crimson text-white"
                      : "text-ink-muted hover:text-white"
                  }`}
                >
                  {a}
                </button>
              ))}
            </div>
            {props.keyAction === "generate" ? (
              <div className="inline-flex border border-hairline bg-well p-0.5 text-[10px] font-mono">
                {(["V1", "C1"] as const).map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => props.setKeySuite(s)}
                    className={`px-2.5 py-1 transition-colors ${
                      props.keySuite === s
                        ? "bg-white/10 font-medium text-white"
                        : "text-ink-muted hover:text-ink-secondary"
                    }`}
                  >
                    {s === "V1" ? "V1 · X-Wing" : "C1 · Legacy"}
                  </button>
                ))}
              </div>
            ) : null}
          </div>
        </div>
        <div className="space-y-4 p-4">
          {props.keyAction === "recover" ? (
            <input
              type="text"
              value={props.recoveryInput}
              onChange={(e) => props.setRecoveryInput(e.target.value)}
              placeholder="Paste 64-hex-char 256-bit recovery code"
              className="console-input w-full font-mono text-xs"
            />
          ) : null}
          <div className="flex flex-wrap gap-2.5">
            <input
              type="password"
              value={props.passphrase}
              onChange={(e) => props.setPassphrase(e.target.value)}
              placeholder={
                props.keyAction === "unlock"
                  ? "Enter your vault passphrase to unlock"
                  : props.keyAction === "recover"
                  ? "New vault passphrase (10+ chars)"
                  : "Vault passphrase (10+ chars, distinct from login password)"
              }
              className="console-input min-w-[260px] flex-1"
            />
            {props.keyAction === "generate" ? (
              <button type="button" disabled={props.busy} onClick={props.onGenerateKeys} className="btn-accent">
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{props.busy ? "Generating…" : `Generate ${props.keySuite} Identity`}</span>
              </button>
            ) : props.keyAction === "unlock" ? (
              <button type="button" disabled={props.busy} onClick={props.onUnlockKeys} className="btn-accent">
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{props.busy ? "Unlocking…" : "Unlock Stored Key"}</span>
              </button>
            ) : (
              <button type="button" disabled={props.busy} onClick={props.onRecoverKeys} className="btn-accent">
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{props.busy ? "Recovering…" : "Recover & Re-wrap"}</span>
              </button>
            )}
          </div>

          {props.vaultIdentity ? (
            <div className="rounded-md border border-emerald-500/25 bg-emerald-500/[0.04] p-3.5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-medium text-emerald-300">Active Key Fingerprint (SHA-256 over JCS)</span>
                <span className="font-mono text-[10px] text-ink-muted">{props.vaultIdentity.suite}</span>
              </div>
              <div className="break-all border border-hairline bg-well px-3 py-2 font-mono text-[11px] text-ink-primary">
                <DecryptedText text={props.vaultIdentity.fpr} animateOn="hover" speed={20} maxIterations={10} />
              </div>
              {props.recoveryCode ? (
                <div className="space-y-2 border-t border-hairline pt-3">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-amber-300">
                      Offline 256-bit Recovery Code (save now — shown once)
                    </span>
                    <button type="button" onClick={copyRecovery} className="btn-ghost py-1 text-[11px]">
                      {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                      <span>{copied ? "Copied" : "Copy"}</span>
                    </button>
                  </div>
                  <div className="grid grid-cols-4 gap-1.5 sm:grid-cols-8">
                    {formatCodeGroups(props.recoveryCode).map((grp, i) => (
                      <span
                        key={i}
                        className="rounded border border-hairline bg-well px-1.5 py-1 text-center font-mono text-[11px] text-ink-primary tabular-nums"
                      >
                        {grp}
                      </span>
                    ))}
                  </div>
                  <label className="flex items-center gap-2 pt-1 text-xs text-ink-secondary">
                    <input
                      type="checkbox"
                      checked={props.savedRecovery}
                      onChange={(e) => props.setSavedRecovery(e.target.checked)}
                    />
                    <span>I stored this recovery code offline</span>
                  </label>
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      </div>

      {/* Master-Detail Workspace: Dropzone + File Table | Inspector Drawer */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-5">
        <div className="space-y-4 lg:col-span-3">
          {/* Drag-and-drop Upload Zone */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              const f = e.dataTransfer.files?.[0];
              if (f) props.setSelectedFile(f);
            }}
            className={`console-panel flex flex-col items-center justify-between gap-4 border-dashed p-5 transition-colors sm:flex-row ${
              dragging ? "border-blue-500 bg-blue-500/[0.06]" : "border-hairline-strong"
            }`}
          >
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-hairline bg-well">
                <Upload className="h-4 w-4 text-ink-secondary" aria-hidden="true" />
              </div>
              <div>
                <div className="text-[13px] font-medium">
                  {props.selectedFile ? props.selectedFile.name : "Drop a file to encrypt client-side"}
                </div>
                <div className="font-mono text-[10px] text-ink-muted">
                  {props.selectedFile
                    ? `${(props.selectedFile.size / 1024).toFixed(1)} KiB · ${Math.max(1, Math.ceil(props.selectedFile.size / 1048576))} chunk(s)`
                    : "AES-256-GCM 1 MiB chunks · max 100 MiB"}
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <label className="btn-ghost cursor-pointer">
                <span>Browse</span>
                <input
                  type="file"
                  className="sr-only"
                  onChange={(e) => props.setSelectedFile(e.target.files?.[0] ?? null)}
                />
              </label>
              <button
                type="button"
                disabled={props.busy || !props.selectedFile}
                onClick={props.onUpload}
                className="btn-primary"
              >
                Encrypt &amp; Upload
              </button>
            </div>
          </div>

          {/* File List Table */}
          <div className="console-panel overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-4 py-3">
              <div className="flex items-center gap-2">
                <FileLock2 className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
                <h2 className="text-[13px] font-medium">Stored Envelopes</h2>
                <span className="font-mono text-[10px] text-ink-muted tabular-nums">{filtered.length}</span>
              </div>
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by ID…"
                className="console-input w-44 py-1 text-xs"
              />
            </div>

            {filtered.length === 0 ? (
              <div className="px-4 py-12 text-center">
                <FileLock2 className="mx-auto h-6 w-6 text-ink-muted/60" aria-hidden="true" />
                <p className="mt-2 text-sm text-ink-secondary">No encrypted files yet</p>
                <p className="mt-0.5 text-xs text-ink-muted">
                  Generate a vault key above, then drop a file to encrypt and upload.
                </p>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-hairline bg-well text-[10px] font-medium uppercase tracking-wider text-ink-muted">
                    <tr>
                      <th className="px-4 py-2">File ID</th>
                      <th className="px-4 py-2">Suite</th>
                      <th className="px-4 py-2">Rev</th>
                      <th className="px-4 py-2 text-right">Chunks</th>
                      <th className="px-4 py-2 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-hairline">
                    {filtered.map((f) => {
                      const selected = inspected?.file_id === f.file_id;
                      return (
                        <tr
                          key={f.file_id}
                          onClick={() => {
                            setActiveId(f.file_id);
                            props.setShareFileId(f.file_id);
                            props.onSelectFileRow(f.file_id);
                          }}
                          className={`cursor-pointer transition-colors ${
                            selected ? "bg-blue-500/[0.06]" : "hover:bg-white/[0.02]"
                          }`}
                        >
                          <td className="px-4 py-2.5 font-mono text-ink-primary">
                            {f.file_id.slice(0, 12)}…
                          </td>
                          <td className="px-4 py-2.5">
                            <StatusBadge status={f.suite === "V1" ? "hybrid" : "classical"} detail={f.suite} />
                          </td>
                          <td className="px-4 py-2.5 font-mono text-ink-secondary tabular-nums">
                            v{f.current_version}/r{f.latest_revision}
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono text-ink-secondary tabular-nums">
                            {f.chunk_count}
                          </td>
                          <td className="px-4 py-2.5 text-right" onClick={(e) => e.stopPropagation()}>
                            <div className="inline-flex gap-1.5">
                              <button
                                type="button"
                                onClick={() => props.onDownload(f.file_id)}
                                className="btn-ghost py-1"
                                title="Verify signature & decrypt"
                              >
                                <Download className="h-3 w-3" aria-hidden="true" />
                              </button>
                              <button
                                type="button"
                                onClick={() => props.onDelete(f.file_id)}
                                className="btn-danger py-1"
                                title="Delete file"
                              >
                                <Trash2 className="h-3 w-3" aria-hidden="true" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        {/* Right Inspector & Recipient Sharing Drawer */}
        <div className="console-panel flex flex-col lg:col-span-2">
          <div className="flex items-center gap-2 border-b border-hairline px-4 py-3">
            <Share2 className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
            <h2 className="text-[13px] font-medium">Inspector &amp; Sharing</h2>
          </div>

          <div className="flex-1 space-y-4 p-4">
            {inspected ? (
              <div className="rounded-md border border-hairline bg-well p-3 space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="section-label">Selected Envelope</span>
                  <StatusBadge status={inspected.suite === "V1" ? "hybrid" : "classical"} detail={inspected.suite} />
                </div>
                <div className="break-all font-mono text-[11px] text-ink-primary">{inspected.file_id}</div>
                <div className="grid grid-cols-3 gap-2 border-t border-hairline pt-2 font-mono text-[11px] tabular-nums">
                  <div>
                    <div className="text-[9px] uppercase text-ink-muted">Version</div>
                    <div>v{inspected.current_version}</div>
                  </div>
                  <div>
                    <div className="text-[9px] uppercase text-ink-muted">Revision</div>
                    <div>r{inspected.latest_revision}</div>
                  </div>
                  <div>
                    <div className="text-[9px] uppercase text-ink-muted">Recipients</div>
                    <div>{inspected.recipient_count}</div>
                  </div>
                </div>
                {props.selectedDetail && props.selectedDetail.file_id === inspected.file_id ? (
                  <div className="space-y-2 border-t border-hairline pt-2">
                    {props.selectedDetail.manifest.content_suite &&
                    props.selectedDetail.manifest.content_suite !== props.selectedDetail.manifest.suite ? (
                      <div className="border border-amber-500/40 bg-amber-500/10 px-2 py-1 font-mono text-[10px] text-amber-200">
                        re-wrapped: chunks still on {props.selectedDetail.manifest.content_suite}
                      </div>
                    ) : null}
                    <div className="text-[9px] uppercase text-ink-muted">Authorized Recipients</div>
                    <div className="space-y-1">
                      {props.selectedDetail.manifest.recipients.map((r) => {
                        const isOwner = r.fpr === props.selectedDetail!.manifest.owner_fpr;
                        return (
                          <div key={r.fpr} className="flex items-center justify-between gap-2 font-mono text-[10px]">
                            <span className="truncate text-ink-secondary" title={r.fpr}>
                              {r.fpr.slice(0, 12)}… {isOwner ? "(owner)" : ""}
                            </span>
                            {!isOwner ? (
                              <button
                                type="button"
                                disabled={props.busy}
                                onClick={() => props.onRevokeRecipient(inspected.file_id, r.fpr)}
                                className="border border-crimson/50 px-1.5 py-0.5 text-[9px] uppercase text-red-200 hover:bg-crimson hover:text-white"
                              >
                                Revoke
                              </button>
                            ) : null}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ) : null}
              </div>
            ) : (
              <div className="rounded-md border border-hairline bg-well px-3 py-4 text-center text-xs text-ink-muted">
                Select a file row or paste a File ID below to inspect &amp; share.
              </div>
            )}

            <div className="space-y-2.5">
              <label className="block space-y-1">
                <span className="section-label">File ID</span>
                <input
                  type="text"
                  value={props.shareFileId}
                  onChange={(e) => props.setShareFileId(e.target.value)}
                  placeholder="UUID"
                  className="console-input w-full font-mono text-xs"
                />
              </label>
              <label className="block space-y-1">
                <span className="section-label">Recipient User ID</span>
                <input
                  type="text"
                  value={props.shareUserId}
                  onChange={(e) => props.setShareUserId(e.target.value)}
                  placeholder="Target user UUID"
                  className="console-input w-full font-mono text-xs"
                />
              </label>
              <button
                type="button"
                disabled={props.busy}
                onClick={() => props.onShare()}
                className="btn-accent w-full"
              >
                <Share2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Verify Fingerprint Pin &amp; Share</span>
              </button>
              <p className="text-[11px] leading-relaxed text-ink-muted">
                Trust-on-first-use pinning blocks sharing if a recipient&apos;s key changes. Revoking removes future server access; previously downloaded copies stay exposed.
              </p>
            </div>

            {props.pendingKeyChange ? (
              <div role="alert" className="rounded-md border border-red-500/40 bg-red-500/10 p-3 space-y-2 text-xs">
                <div className="font-semibold text-red-300">Key Fingerprint Changed</div>
                <p className="text-red-200/90">{props.pendingKeyChange.message}</p>
                <button
                  type="button"
                  onClick={() => props.onShare(props.pendingKeyChange!.newFpr)}
                  className="btn-danger w-full justify-center"
                >
                  Confirm New Fingerprint &amp; Share
                </button>
              </div>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}
