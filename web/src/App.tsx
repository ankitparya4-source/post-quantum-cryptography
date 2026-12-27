import { useCallback, useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, X } from "lucide-react";
import { AppShell, type NavId } from "./components/AppShell";
import { LandingHero } from "./features/LandingHero";
import { diffCbomFindings, type CbomDiffResult } from "./features/cbomDiff";
import { type BenchDisplayRow } from "./features/LabCharts";
import { LabView } from "./features/LabView";
import { MigrationView } from "./features/MigrationView";
import { OverviewView } from "./features/OverviewView";
import { ScannerView } from "./features/ScannerView";
import { SettingsView } from "./features/SettingsView";
import { VaultView, type VaultFileDetail, type VaultFileRow } from "./features/VaultView";
import {
  KeyChangeBlockedError,
  RecipientTrustStore,
  base64ToBytes,
  verifySignerKeyBinding,
  type SuiteId,
  type VaultIdentity,
} from "./crypto";
import type { WorkerRequest, WorkerResponse } from "./workers/cryptoWorker";

type TokenMode = "RS256" | "Ed25519" | "ML-DSA-65";

interface ProblemError {
  title: string;
  detail: string;
  error_id?: string;
}

function runWorker(req: WorkerRequest): Promise<WorkerResponse> {
  return new Promise((resolve) => {
    const worker = new Worker(new URL("./workers/cryptoWorker.ts", import.meta.url), {
      type: "module",
    });
    worker.onmessage = (ev: MessageEvent<WorkerResponse>) => {
      worker.terminate();
      resolve(ev.data);
    };
    worker.onerror = (err) => {
      worker.terminate();
      resolve({ id: req.id, ok: false, error: err.message });
    };
    worker.postMessage(req);
  });
}

export default function App() {
  const [showLanding, setShowLanding] = useState(true);
  const [nav, setNav] = useState<NavId>("overview");
  // Gate 1 #12: access token lives strictly in React memory — NEVER localStorage/sessionStorage
  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [tokenMode, setTokenMode] = useState<TokenMode>("RS256");
  const [userEmail, setUserEmail] = useState<string | null>(null);
  const [userRole, setUserRole] = useState<"user" | "admin">("user");
  const [announcement, setAnnouncement] = useState("");
  const [errorBox, setErrorBox] = useState<ProblemError | null>(null);
  const [infoNotice, setInfoNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Vault state
  const [vaultIdentity, setVaultIdentity] = useState<VaultIdentity | null>(null);
  const [keyAction, setKeyAction] = useState<"generate" | "unlock" | "recover">("generate");
  const [passphrase, setPassphrase] = useState("");
  const [recoveryInput, setRecoveryInput] = useState("");
  const [keySuite, setKeySuite] = useState<SuiteId>("V1");
  const [recoveryCode, setRecoveryCode] = useState<string | null>(null);
  const [savedRecovery, setSavedRecovery] = useState(false);
  const [files, setFiles] = useState<VaultFileRow[]>([]);
  const [selectedDetail, setSelectedDetail] = useState<VaultFileDetail | null>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);

  // Sharing + pinning state
  const [trustStore] = useState(() => new RecipientTrustStore());
  const [shareFileId, setShareFileId] = useState("");
  const [shareUserId, setShareUserId] = useState("");
  const [pendingKeyChange, setPendingKeyChange] = useState<{ userId: string; newFpr: string; message: string } | null>(null);

  // Migration state
  const [migrationMode, setMigrationMode] = useState<"re-wrap" | "re-encrypt">("re-encrypt");
  const [legacyIdentity, setLegacyIdentity] = useState<VaultIdentity | null>(null);
  const [legacyPassphrase, setLegacyPassphrase] = useState("");
  const [migrationLog, setMigrationLog] = useState<Array<{ fileId: string; status: string; detail: string }>>([]);

  // Auth / Admin Policy state
  const [authTab, setAuthTab] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [modeRevision, setModeRevision] = useState(1);
  const [targetMode, setTargetMode] = useState<TokenMode>("ML-DSA-65");
  const [minMode, setMinMode] = useState<"classical" | "pqc">("classical");

  // Scanner state
  const [scanType, setScanType] = useState<"tls" | "jwks" | "repo">("tls");
  const [scanTarget, setScanTarget] = useState("localhost:8443");
  const [repoZip, setRepoZip] = useState<File | null>(null);
  const [authorized, setAuthorized] = useState(false);
  const [lifetimeY, setLifetimeY] = useState(7);
  const [migrationY, setMigrationY] = useState(2);
  const [horizonY, setHorizonY] = useState(10);
  const [scanResult, setScanResult] = useState<any | null>(null);
  const [cbomDiff, setCbomDiff] = useState<CbomDiffResult | null>(null);

  // Lab & telemetry state
  const [benchIter, setBenchIter] = useState(10);
  const [browserBenchRows, setBrowserBenchRows] = useState<BenchDisplayRow[]>([]);
  const [serverBenchRows, setServerBenchRows] = useState<BenchDisplayRow[]>([]);
  const [serverBenchEnv, setServerBenchEnv] = useState<string | null>(null);
  const [telemetryRows, setTelemetryRows] = useState<any[]>([]);
  const [telemetryState, setTelemetryState] = useState<"connecting" | "live" | "stale">("connecting");
  const [telemetryTime, setTelemetryTime] = useState("");

  const authHeaders = useCallback(
    (extra?: Record<string, string>): Record<string, string> => ({
      ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      ...extra,
    }),
    [accessToken]
  );

  const loadFiles = useCallback(async () => {
    if (!accessToken) return;
    const res = await fetch("/api/v1/files", { headers: authHeaders() });
    if (res.ok) setFiles((await res.json()).files ?? []);
  }, [accessToken, authHeaders]);

  const loadAdminMode = useCallback(async () => {
    if (!accessToken || userRole !== "admin") return;
    const res = await fetch("/api/v1/admin/crypto-mode", { headers: authHeaders() });
    if (res.ok) {
      const cfg = await res.json();
      setTokenMode(cfg.mode);
      setTargetMode(cfg.mode);
      setMinMode(cfg.min_mode);
      setModeRevision(cfg.revision);
    }
  }, [accessToken, userRole, authHeaders]);

  const refreshTelemetry = useCallback(async () => {
    if (!accessToken) return;
    try {
      const res = await fetch("/api/v1/telemetry", { headers: authHeaders() });
      if (!res.ok) {
        setTelemetryState("stale");
        return;
      }
      setTelemetryRows((await res.json()).aggregates ?? []);
      setTelemetryState("live");
      setTelemetryTime(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }));
    } catch {
      setTelemetryState("stale");
    }
  }, [accessToken, authHeaders]);

  const sendClientTelemetry = useCallback(
    async (samples: Array<{ op: string; alg: string; suite: SuiteId | null; duration_ns: number; bytes_in: number; bytes_out: number }>) => {
      if (!accessToken || samples.length === 0) return;
      await fetch("/api/v1/telemetry/client", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ samples }),
      }).catch(() => undefined);
    },
    [accessToken, authHeaders]
  );

  // Silent session restore from HttpOnly SameSite=Strict refresh cookie (keeps access token memory-only)
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch("/api/v1/auth/refresh", { method: "POST", credentials: "include" });
        if (!res.ok || cancelled) return;
        const data = await res.json();
        if (cancelled) return;
        setAccessToken(data.access_token);
        setTokenMode(data.alg);
        setUserEmail(data.user.email);
        setUserRole(data.user.role);
      } catch {
        // No active session cookie — stay signed out cleanly
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  // Connect WS /ws/events using first-message JWT auth (TRD §3)
  useEffect(() => {
    if (!accessToken) return;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/events`);
    ws.onopen = () => {
      ws.send(JSON.stringify({ type: "auth", token: accessToken }));
    };
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(String(ev.data));
        if (msg.type === "ready") setTelemetryState("live");
      } catch {
        // ignore malformed frames
      }
    };
    return () => {
      ws.close();
    };
  }, [accessToken]);

  useEffect(() => {
    void loadFiles();
    void loadAdminMode();
    void refreshTelemetry();
  }, [loadFiles, loadAdminMode, refreshTelemetry]);

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorBox(null);
    setInfoNotice(null);
    setBusy(true);
    try {
      const endpoint = authTab === "login" ? "/api/v1/auth/login" : "/api/v1/auth/register";
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ email, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorBox({ title: data.title ?? "Auth error", detail: data.detail ?? "Request failed.", error_id: data.error_id });
        return;
      }
      if (authTab === "register") {
        setInfoNotice("Account created. Sign in to start a session.");
        setAuthTab("login");
        setPassword("");
        return;
      }
      setAccessToken(data.access_token);
      setTokenMode(data.alg);
      setUserEmail(data.user.email);
      setUserRole(data.user.role);
      setPassword("");
      setAnnouncement(`Signed in with ${data.alg} token`);
      setInfoNotice(`Signed in using ${data.alg} JWT (in-memory only).`);
    } catch {
      setErrorBox({ title: "Network error", detail: "API unreachable. No data was modified." });
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    await fetch("/api/v1/auth/logout", { method: "POST", credentials: "include" }).catch(() => undefined);
    setAccessToken(null);
    setUserEmail(null);
    setUserRole("user");
    setVaultIdentity(null);
    setFiles([]);
    setAnnouncement("Signed out and vault locked.");
  }

  async function handleApplyCryptoMode() {
    if (!accessToken || userRole !== "admin") return;
    setErrorBox(null);
    setInfoNotice(null);
    setBusy(true);
    try {
      const res = await fetch("/api/v1/admin/crypto-mode", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ mode: targetMode, min_mode: minMode, expected_revision: modeRevision }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorBox({ title: data.title ?? "Mode switch failed", detail: data.detail ?? "Reload and retry.", error_id: data.error_id });
        return;
      }
      setTokenMode(data.mode);
      setMinMode(data.min_mode);
      setModeRevision(data.revision);
      setInfoNotice(`Switched JWT mode to ${data.mode} (min_mode=${data.min_mode}, rev=${data.revision}).`);
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerateKeys() {
    if (passphrase.length < 10) {
      setErrorBox({ title: "Weak passphrase", detail: "Vault passphrase must be at least 10 characters." });
      return;
    }
    setErrorBox(null);
    setInfoNotice(null);
    setBusy(true);
    const res = await runWorker({ id: Date.now(), type: "keygen", suite: keySuite, passphrase });
    setBusy(false);
    if (!res.ok || res.type !== "keygen") {
      setErrorBox({ title: "Key generation failed", detail: !res.ok ? res.error : "Worker error" });
      return;
    }
    if (accessToken) {
      const up = await fetch("/api/v1/keys/me", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(res.bundle),
      });
      if (!up.ok) {
        const err = await up.json();
        setErrorBox({ title: err.title ?? "Key upload failed", detail: err.detail, error_id: err.error_id });
        return;
      }
    }
    setVaultIdentity(res.identity);
    setRecoveryCode(res.recoveryCode);
    setPassphrase("");
    setInfoNotice(`Generated & unlocked ${keySuite} identity${accessToken ? " (public keys synced)" : " (local session)"}.`);
  }

  async function handleUnlockKeys() {
    if (!accessToken) {
      setErrorBox({ title: "Sign in required", detail: "Sign in under Policy first to fetch your encrypted key bundle." });
      return;
    }
    if (!passphrase) {
      setErrorBox({ title: "Missing passphrase", detail: "Enter your vault passphrase." });
      return;
    }
    setErrorBox(null);
    setInfoNotice(null);
    setBusy(true);
    try {
      const kRes = await fetch("/api/v1/keys/me", { headers: authHeaders() });
      const bundle = await kRes.json();
      if (!kRes.ok) {
        setErrorBox({ title: bundle.title ?? "Key bundle not found", detail: bundle.detail, error_id: bundle.error_id });
        return;
      }
      const un = await runWorker({ id: Date.now(), type: "unlock", bundle, passphrase });
      if (!un.ok || un.type !== "unlock") {
        setErrorBox({ title: "Unlock failed", detail: !un.ok ? un.error : "Wrong passphrase or damaged key data." });
        return;
      }
      setVaultIdentity(un.identity);
      setPassphrase("");
      setInfoNotice(`Unlocked ${un.identity.suite} vault key (${un.identity.fpr.slice(0, 12)}…).`);
    } finally {
      setBusy(false);
    }
  }

  async function handleRecoverKeys() {
    if (!accessToken) {
      setErrorBox({ title: "Sign in required", detail: "Sign in under Policy first to recover your encrypted key bundle." });
      return;
    }
    if (recoveryInput.trim().length !== 64 || passphrase.length < 10) {
      setErrorBox({ title: "Invalid input", detail: "Provide your 64-hex-char recovery code and a new 10+ char passphrase." });
      return;
    }
    setErrorBox(null);
    setInfoNotice(null);
    setBusy(true);
    try {
      const kRes = await fetch("/api/v1/keys/me", { headers: authHeaders() });
      const bundle = await kRes.json();
      if (!kRes.ok) {
        setErrorBox({ title: bundle.title ?? "Key bundle not found", detail: bundle.detail, error_id: bundle.error_id });
        return;
      }
      const rec = await runWorker({
        id: Date.now(),
        type: "recover",
        bundle,
        recoveryCode: recoveryInput.trim(),
        newPassphrase: passphrase,
      });
      if (!rec.ok || rec.type !== "recover") {
        setErrorBox({ title: "Recovery failed", detail: !rec.ok ? rec.error : "Invalid recovery code." });
        return;
      }
      const up = await fetch("/api/v1/keys/me", {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(rec.bundle),
      });
      if (!up.ok) {
        const err = await up.json();
        setErrorBox({ title: err.title ?? "Recovery save failed", detail: err.detail, error_id: err.error_id });
        return;
      }
      setVaultIdentity(rec.identity);
      setRecoveryCode(rec.newRecoveryCode);
      setRecoveryInput("");
      setPassphrase("");
      setInfoNotice("Recovered vault key, updated passphrase, and rotated your 256-bit recovery code.");
    } finally {
      setBusy(false);
    }
  }

  async function handleSelectFileRow(fileId: string) {
    if (!accessToken) return;
    const res = await fetch(`/api/v1/files/${fileId}`, { headers: authHeaders() });
    if (res.ok) setSelectedDetail(await res.json());
  }

  async function handleUpload() {
    if (!accessToken || !vaultIdentity || !selectedFile) {
      setErrorBox({ title: "Missing prerequisite", detail: "Sign in, unlock vault, and choose a file first." });
      return;
    }
    setErrorBox(null);
    setInfoNotice(null);
    setBusy(true);
    try {
      const bytes = new Uint8Array(await selectedFile.arrayBuffer());
      const chunkCount = Math.max(1, Math.ceil(bytes.length / 1048576));
      const initRes = await fetch("/api/v1/files", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ suite: vaultIdentity.suite, size: bytes.length, chunk_count: chunkCount }),
      });
      const init = await initRes.json();
      if (!initRes.ok) {
        setErrorBox({ title: init.title ?? "Upload init failed", detail: init.detail, error_id: init.error_id });
        return;
      }
      const encRes = await runWorker({
        id: Date.now(),
        type: "encrypt",
        identity: vaultIdentity,
        fileId: init.file_id,
        plaintext: bytes,
        metadata: { filename: selectedFile.name, mimeType: selectedFile.type || "application/octet-stream" },
        recipients: [],
      });
      if (!encRes.ok || encRes.type !== "encrypt") {
        setErrorBox({ title: "Encryption failed", detail: !encRes.ok ? encRes.error : "Worker error" });
        return;
      }
      for (let i = 0; i < encRes.chunks.length; i++) {
        const up = await fetch(`/api/v1/files/${init.file_id}/v/${init.version}/chunks/${i}`, {
          method: "PUT",
          headers: authHeaders({ "Content-Type": "application/octet-stream" }),
          body: encRes.chunks[i] as unknown as BodyInit,
        });
        if (!up.ok) {
          setErrorBox({ title: "Chunk upload failed", detail: `Chunk ${i} failed. Retry safely.` });
          return;
        }
      }
      const commit = await fetch(`/api/v1/files/${init.file_id}/v/${init.version}/commit`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ manifest: encRes.manifest, signature: encRes.signatureB64 }),
      });
      if (!commit.ok) {
        const err = await commit.json();
        setErrorBox({ title: err.title ?? "Commit failed", detail: err.detail, error_id: err.error_id });
        return;
      }
      setSelectedFile(null);
      setInfoNotice(`Encrypted & signed (${vaultIdentity.suite}) in ${encRes.elapsedMs} ms (${encRes.chunks.length} chunk(s)).`);
      void sendClientTelemetry([
        {
          op: "file_encrypt",
          alg: vaultIdentity.suite === "V1" ? "X-Wing+AES-256-GCM" : "X25519+AES-256-GCM",
          suite: vaultIdentity.suite,
          duration_ns: Math.round(encRes.elapsedMs * 1_000_000),
          bytes_in: bytes.length,
          bytes_out: encRes.chunks.reduce((sum, c) => sum + c.length, 0),
        },
      ]);
      await loadFiles();
    } finally {
      setBusy(false);
    }
  }

  async function handleDownload(fileId: string) {
    if (!accessToken || !vaultIdentity) return;
    setErrorBox(null);
    setBusy(true);
    try {
      const detailRes = await fetch(`/api/v1/files/${fileId}`, { headers: authHeaders() });
      const detail = await detailRes.json();
      if (!detailRes.ok) {
        setErrorBox({ title: detail.title ?? "Fetch failed", detail: detail.detail, error_id: detail.error_id });
        return;
      }
      const ownerSigPk = base64ToBytes(detail.owner_sig_pk_b64);
      try {
        await verifySignerKeyBinding({
          trustStore,
          ownerId: String(detail.owner_id),
          expectedOwnerFpr: String(detail.manifest.owner_fpr),
          ownerSigPublicKey: ownerSigPk,
          selfIdentity: vaultIdentity,
        });
      } catch (err) {
        setErrorBox({
          title: "Signer key verification failed. Nothing was saved.",
          detail: err instanceof Error ? err.message : String(err),
        });
        return;
      }
      const chunks: Uint8Array[] = [];
      for (let i = 0; i < detail.manifest.chunks.length; i++) {
        const chRes = await fetch(`/api/v1/files/${fileId}/chunks/${i}`, { headers: authHeaders() });
        if (!chRes.ok) {
          setErrorBox({ title: "Integrity check failed", detail: "Missing chunk. Nothing was saved." });
          return;
        }
        chunks.push(new Uint8Array(await chRes.arrayBuffer()));
      }
      const decRes = await runWorker({
        id: Date.now(),
        type: "decrypt",
        identity: vaultIdentity,
        ownerSigPublicKey: ownerSigPk,
        manifest: detail.manifest,
        signature: base64ToBytes(detail.signature_b64),
        chunks,
      });
      if (!decRes.ok || decRes.type !== "decrypt") {
        setErrorBox({ title: "Integrity check failed. Nothing was saved.", detail: !decRes.ok ? decRes.error : "Worker error" });
        return;
      }
      const blob = new Blob([decRes.plaintext as unknown as BlobPart], { type: decRes.metadata.mimeType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = decRes.metadata.filename;
      a.click();
      URL.revokeObjectURL(url);
      setInfoNotice(`Verified signature & decrypted ${decRes.metadata.filename} (${decRes.elapsedMs} ms).`);
      void sendClientTelemetry([
        {
          op: "file_decrypt",
          alg: detail.manifest.suite === "V1" ? "X-Wing+AES-256-GCM" : "X25519+AES-256-GCM",
          suite: detail.manifest.suite,
          duration_ns: Math.round(decRes.elapsedMs * 1_000_000),
          bytes_in: chunks.reduce((sum, c) => sum + c.length, 0),
          bytes_out: decRes.plaintext.length,
        },
      ]);
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(fileId: string) {
    if (!accessToken) return;
    const res = await fetch(`/api/v1/files/${fileId}`, { method: "DELETE", headers: authHeaders() });
    if (res.ok) {
      setInfoNotice("Deleted file and ciphertext blobs.");
      await loadFiles();
    }
  }

  async function handleShare(confirmNewFpr?: string) {
    if (!accessToken || !vaultIdentity || !shareFileId.trim() || !shareUserId.trim()) {
      setErrorBox({ title: "Missing sharing details", detail: "Unlock vault, select a file, and enter recipient user ID." });
      return;
    }
    setErrorBox(null);
    setBusy(true);
    try {
      const keyRes = await fetch(`/api/v1/keys/${encodeURIComponent(shareUserId.trim())}`, { headers: authHeaders() });
      const recKey = await keyRes.json();
      if (!keyRes.ok) {
        setErrorBox({ title: recKey.title ?? "Recipient key not found", detail: recKey.detail, error_id: recKey.error_id });
        return;
      }
      if (confirmNewFpr) {
        trustStore.confirmKeyChange(shareUserId.trim(), confirmNewFpr);
        setPendingKeyChange(null);
      } else {
        try {
          trustStore.pinOrVerify(shareUserId.trim(), recKey.fpr);
        } catch (err) {
          if (err instanceof KeyChangeBlockedError) {
            setPendingKeyChange({ userId: shareUserId.trim(), newFpr: recKey.fpr, message: err.message });
            return;
          }
          throw err;
        }
      }
      const detailRes = await fetch(`/api/v1/files/${shareFileId.trim()}`, { headers: authHeaders() });
      const detail = await detailRes.json();
      if (!detailRes.ok) {
        setErrorBox({ title: detail.title ?? "File fetch failed", detail: detail.detail, error_id: detail.error_id });
        return;
      }
      const etag = detailRes.headers.get("ETag") ?? detail.etag;
      // Preserve ALL existing recipients so sharing with a new user never drops earlier ones
      const existingRecipients: Array<{ fpr: string; kemPublicKey: Uint8Array }> = [];
      for (const r of detail.manifest.recipients as Array<{ fpr: string }>) {
        if (r.fpr === vaultIdentity.fpr || r.fpr === recKey.fpr) continue;
        const rkRes = await fetch(`/api/v1/keys/fpr/${r.fpr}`, { headers: authHeaders() });
        if (rkRes.ok) {
          const rk = await rkRes.json();
          existingRecipients.push({ fpr: rk.fpr, kemPublicKey: base64ToBytes(rk.kem_pk_b64) });
        }
      }
      const rw = await runWorker({
        id: Date.now(),
        type: "rewrap",
        legacyOwner: vaultIdentity,
        targetOwner: vaultIdentity,
        legacyManifest: detail.manifest,
        legacySignature: base64ToBytes(detail.signature_b64),
        targetRecipients: [
          ...existingRecipients,
          { fpr: recKey.fpr, kemPublicKey: base64ToBytes(recKey.kem_pk_b64) },
        ],
      });
      if (!rw.ok || rw.type !== "rewrap") {
        setErrorBox({ title: "Share re-sign failed", detail: !rw.ok ? rw.error : "Worker error" });
        return;
      }
      const revRes = await fetch(`/api/v1/files/${shareFileId.trim()}/revisions`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json", "If-Match": etag }),
        body: JSON.stringify({ manifest: rw.manifest, signature: rw.signatureB64 }),
      });
      if (!revRes.ok) {
        const err = await revRes.json();
        setErrorBox({ title: err.title ?? "Revision rejected", detail: err.detail, error_id: err.error_id });
        return;
      }
      setInfoNotice(`Shared with ${shareUserId.trim()} (pinned ${recKey.fpr.slice(0, 12)}…).`);
      await loadFiles();
      await handleSelectFileRow(shareFileId.trim());
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeRecipient(fileId: string, revokeFpr: string) {
    if (!accessToken || !vaultIdentity) return;
    setErrorBox(null);
    setBusy(true);
    try {
      const detailRes = await fetch(`/api/v1/files/${fileId}`, { headers: authHeaders() });
      const detail = await detailRes.json();
      if (!detailRes.ok) {
        setErrorBox({ title: detail.title ?? "File fetch failed", detail: detail.detail, error_id: detail.error_id });
        return;
      }
      const remaining: Array<{ fpr: string; kemPublicKey: Uint8Array }> = [];
      for (const r of detail.manifest.recipients as Array<{ fpr: string }>) {
        if (r.fpr === revokeFpr || r.fpr === vaultIdentity.fpr) continue;
        const rkRes = await fetch(`/api/v1/keys/fpr/${r.fpr}`, { headers: authHeaders() });
        if (rkRes.ok) {
          const rk = await rkRes.json();
          remaining.push({ fpr: rk.fpr, kemPublicKey: base64ToBytes(rk.kem_pk_b64) });
        }
      }
      const chunks: Uint8Array[] = [];
      for (let i = 0; i < detail.manifest.chunks.length; i++) {
        const cRes = await fetch(`/api/v1/files/${fileId}/chunks/${i}`, { headers: authHeaders() });
        if (!cRes.ok) {
          setErrorBox({ title: "Revoke aborted", detail: `Missing chunk ${i}. Original version kept.` });
          return;
        }
        chunks.push(new Uint8Array(await cRes.arrayBuffer()));
      }
      const re = await runWorker({
        id: Date.now(),
        type: "reencrypt",
        legacyOwner: vaultIdentity,
        targetOwner: vaultIdentity,
        legacyManifest: detail.manifest,
        legacySignature: base64ToBytes(detail.signature_b64),
        legacyChunks: chunks,
        targetRecipients: remaining,
      });
      if (!re.ok || re.type !== "reencrypt") {
        setErrorBox({ title: "Revoke re-encryption failed", detail: !re.ok ? re.error : "Worker error" });
        return;
      }
      const newV = re.manifest.version;
      for (let i = 0; i < re.chunks.length; i++) {
        const up = await fetch(`/api/v1/files/${fileId}/v/${newV}/chunks/${i}`, {
          method: "PUT",
          headers: authHeaders({ "Content-Type": "application/octet-stream" }),
          body: re.chunks[i] as unknown as BodyInit,
        });
        if (!up.ok) {
          setErrorBox({ title: "Revoke chunk upload failed", detail: `Upload v${newV} chunk ${i} failed. Original version kept.` });
          return;
        }
      }
      const cm = await fetch(`/api/v1/files/${fileId}/v/${newV}/commit`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ manifest: re.manifest, signature: re.signatureB64 }),
      });
      if (!cm.ok) {
        const err = await cm.json();
        setErrorBox({ title: err.title ?? "Revoke commit failed", detail: err.detail, error_id: err.error_id });
        return;
      }
      await fetch(`/api/v1/files/${fileId}/v/${detail.version}`, { method: "DELETE", headers: authHeaders() });
      setInfoNotice(`Revoked ${revokeFpr.slice(0, 12)}… with a fresh DEK (v${newV}); purged v${detail.version}. Previously downloaded copies remain exposed.`);
      await loadFiles();
      await handleSelectFileRow(fileId);
    } finally {
      setBusy(false);
    }
  }

  const legacyFiles = files.filter((f) => f.suite === "C1");

  async function handleRunMigration() {
    if (!accessToken || !vaultIdentity || vaultIdentity.suite !== "V1" || !legacyIdentity || legacyIdentity.suite !== "C1") {
      setErrorBox({ title: "Both keys required", detail: "Unlock a V1 target key in Vault and load your legacy C1 key." });
      return;
    }
    setErrorBox(null);
    setBusy(true);
    const logs: Array<{ fileId: string; status: string; detail: string }> = [];
    for (const f of legacyFiles) {
      try {
        const detailRes = await fetch(`/api/v1/files/${f.file_id}`, { headers: authHeaders() });
        const detail = await detailRes.json();
        if (!detailRes.ok) throw new Error(detail.detail ?? "Fetch failed");
        if (migrationMode === "re-wrap") {
          const rw = await runWorker({
            id: Date.now(),
            type: "rewrap",
            legacyOwner: legacyIdentity,
            targetOwner: vaultIdentity,
            legacyManifest: detail.manifest,
            legacySignature: base64ToBytes(detail.signature_b64),
            targetRecipients: [],
          });
          if (!rw.ok || rw.type !== "rewrap") throw new Error(!rw.ok ? rw.error : "Re-wrap failed");
          const revRes = await fetch(`/api/v1/files/${f.file_id}/revisions`, {
            method: "POST",
            headers: authHeaders({ "Content-Type": "application/json", "If-Match": detail.etag }),
            body: JSON.stringify({ manifest: rw.manifest, signature: rw.signatureB64 }),
          });
          if (!revRes.ok) throw new Error("Revision commit failed");
          logs.push({ fileId: f.file_id, status: "done", detail: `re-wrapped to V1 (rev ${rw.manifest.revision})` });
        } else {
          const chunks: Uint8Array[] = [];
          for (let i = 0; i < detail.manifest.chunks.length; i++) {
            const cRes = await fetch(`/api/v1/files/${f.file_id}/chunks/${i}`, { headers: authHeaders() });
            if (!cRes.ok) throw new Error(`Missing chunk ${i}`);
            chunks.push(new Uint8Array(await cRes.arrayBuffer()));
          }
          const re = await runWorker({
            id: Date.now(),
            type: "reencrypt",
            legacyOwner: legacyIdentity,
            targetOwner: vaultIdentity,
            legacyManifest: detail.manifest,
            legacySignature: base64ToBytes(detail.signature_b64),
            legacyChunks: chunks,
            targetRecipients: [],
          });
          if (!re.ok || re.type !== "reencrypt") throw new Error(!re.ok ? re.error : "Re-encrypt failed");
          const newV = re.manifest.version;
          for (let i = 0; i < re.chunks.length; i++) {
            const up = await fetch(`/api/v1/files/${f.file_id}/v/${newV}/chunks/${i}`, {
              method: "PUT",
              headers: authHeaders({ "Content-Type": "application/octet-stream" }),
              body: re.chunks[i] as unknown as BodyInit,
            });
            if (!up.ok) throw new Error(`Upload v${newV} chunk ${i} failed`);
          }
          const cm = await fetch(`/api/v1/files/${f.file_id}/v/${newV}/commit`, {
            method: "POST",
            headers: authHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ manifest: re.manifest, signature: re.signatureB64 }),
          });
          if (!cm.ok) throw new Error("Commit v+1 failed");
          await fetch(`/api/v1/files/${f.file_id}/v/${detail.version}`, { method: "DELETE", headers: authHeaders() });
          logs.push({ fileId: f.file_id, status: "done", detail: `re-encrypted to V1 v${newV}; purged v${detail.version}` });
        }
      } catch (err) {
        logs.push({ fileId: f.file_id, status: "failed", detail: `${err instanceof Error ? err.message : String(err)} (original kept)` });
      }
      setMigrationLog([...logs]);
    }
    setBusy(false);
    await loadFiles();
  }

  async function handleRunScan(e: React.FormEvent) {
    e.preventDefault();
    setErrorBox(null);
    if (!accessToken) {
      setErrorBox({ title: "Authentication required", detail: "Sign in under Access & Policy first." });
      return;
    }
    setBusy(true);
    try {
      let res: Response;
      if (scanType === "repo") {
        if (!repoZip) {
          setErrorBox({ title: "Missing archive", detail: "Select a Python repository ZIP file." });
          return;
        }
        const qs = new URLSearchParams({
          target: repoZip.name,
          data_lifetime_y: String(lifetimeY),
          migration_y: String(migrationY),
          crqc_horizon_y: String(horizonY),
        });
        res = await fetch(`/api/v1/scans/repo?${qs.toString()}`, {
          method: "POST",
          headers: authHeaders({ "Content-Type": "application/zip" }),
          body: await repoZip.arrayBuffer(),
        });
      } else {
        res = await fetch("/api/v1/scans", {
          method: "POST",
          headers: authHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            type: scanType,
            target: scanTarget,
            authorized,
            data_lifetime_y: lifetimeY,
            migration_y: migrationY,
            crqc_horizon_y: horizonY,
          }),
        });
      }
      const data = await res.json();
      if (!res.ok) {
        setErrorBox({ title: data.title ?? "Scan blocked", detail: data.detail ?? "Check target.", error_id: data.error_id });
        return;
      }
      setScanResult(data);
      setAnnouncement("Scan completed.");
    } finally {
      setBusy(false);
    }
  }

  async function handleDownloadCbom() {
    if (!accessToken || !scanResult?.job_id) return;
    const res = await fetch(`/api/v1/scans/${scanResult.job_id}/cbom`, { headers: authHeaders() });
    if (!res.ok) return;
    const blob = new Blob([await res.text()], { type: "application/vnd.cyclonedx+json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cbom-${scanResult.job_id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleBrowserBench() {
    setErrorBox(null);
    setBusy(true);
    const res = await runWorker({ id: Date.now(), type: "bench", iterations: benchIter });
    setBusy(false);
    if (!res.ok || res.type !== "bench") {
      setErrorBox({ title: "Benchmark failed", detail: !res.ok ? res.error : "Worker error" });
      return;
    }
    setBrowserBenchRows(
      res.rows.map((r) => ({
        source: "browser",
        algorithm: r.algorithm,
        operation: r.op,
        n: r.n,
        p50Ms: r.p50Ms,
        p95Ms: r.p95Ms,
        outputBytes: r.bytes,
      }))
    );
    void sendClientTelemetry(
      res.rows.map((r) => ({
        op: `browser_${r.op}`,
        alg: r.algorithm,
        suite: r.algorithm.includes("X-Wing") || r.algorithm.includes("ML-DSA") ? "V1" : "C1",
        duration_ns: Math.round(r.p50Ms * 1_000_000),
        bytes_in: 0,
        bytes_out: r.bytes,
      }))
    );
  }

  async function handleServerBench() {
    if (!accessToken || userRole !== "admin") return;
    setErrorBox(null);
    setBusy(true);
    try {
      const res = await fetch("/api/v1/benchmarks", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          algorithms: ["RSA-2048", "Ed25519", "X25519", "ML-KEM-768", "ML-DSA-65"],
          iterations: Math.min(25, Math.max(5, benchIter)),
          warmup: 3,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorBox({ title: data.title ?? "Server benchmark failed", detail: data.detail, error_id: data.error_id });
        return;
      }
      setServerBenchEnv(`${data.environment.python} · cryptography ${data.environment.cryptography} · ${data.environment.rust_openssl}`);
      setServerBenchRows(
        (data.results as any[]).map((r) => ({
          source: "server",
          algorithm: r.algorithm,
          operation: r.operation,
          n: r.iterations,
          p50Ms: r.p50_ms,
          p95Ms: r.p95_ms,
          outputBytes: r.raw_output_bytes,
        }))
      );
    } finally {
      setBusy(false);
    }
  }

  if (showLanding) {
    return (
      <LandingHero
        tokenMode={tokenMode}
        legacyCount={legacyFiles.length}
        readinessScore={scanResult?.summary?.readiness_score ?? null}
        onEnter={(target) => {
          setNav(target);
          setShowLanding(false);
        }}
      />
    );
  }

  return (
    <AppShell
      nav={nav}
      onNav={setNav}
      onGoLanding={() => setShowLanding(true)}
      tokenMode={tokenMode}
      vaultSuite={vaultIdentity?.suite ?? null}
      vaultFpr={vaultIdentity?.fpr ?? null}
      userEmail={userEmail}
      userRole={userRole}
      legacyCount={legacyFiles.length}
      onLogout={handleLogout}
      announcement={announcement}
    >
      {errorBox ? (
        <div role="alert" className="flex items-start justify-between gap-3 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-100">
          <div className="flex items-start gap-2.5">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
            <div className="space-y-0.5">
              <p className="font-semibold">{errorBox.title}</p>
              <p className="text-red-200/90">{errorBox.detail}</p>
              <p className="font-mono text-[10px] text-red-300/80">
                Data safe: nothing unverified was saved.{errorBox.error_id ? ` · error_id=${errorBox.error_id}` : ""}
              </p>
            </div>
          </div>
          <button type="button" onClick={() => setErrorBox(null)} className="text-red-300 hover:text-white" aria-label="Dismiss error">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ) : null}

      {infoNotice ? (
        <div role="status" className="flex items-center justify-between gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/[0.08] px-4 py-2.5 text-xs text-emerald-200">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" aria-hidden="true" />
            <span>{infoNotice}</span>
          </span>
          <button type="button" onClick={() => setInfoNotice(null)} className="text-emerald-300 hover:text-white" aria-label="Dismiss notice">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ) : null}

      {nav === "overview" && (
        <OverviewView
          readinessScore={scanResult?.summary?.readiness_score ?? null}
          legacyCount={legacyFiles.length}
          totalFiles={files.length}
          tokenMode={tokenMode}
          vaultSuite={vaultIdentity?.suite ?? null}
          hndlCount={scanResult?.summary?.counts?.hndl ?? 0}
          onNav={setNav}
        />
      )}

      {nav === "vault" && (
        <VaultView
          vaultIdentity={vaultIdentity}
          keyAction={keyAction}
          setKeyAction={setKeyAction}
          keySuite={keySuite}
          setKeySuite={setKeySuite}
          passphrase={passphrase}
          setPassphrase={setPassphrase}
          recoveryInput={recoveryInput}
          setRecoveryInput={setRecoveryInput}
          recoveryCode={recoveryCode}
          savedRecovery={savedRecovery}
          setSavedRecovery={setSavedRecovery}
          files={files}
          selectedDetail={selectedDetail}
          selectedFile={selectedFile}
          setSelectedFile={setSelectedFile}
          shareFileId={shareFileId}
          setShareFileId={setShareFileId}
          shareUserId={shareUserId}
          setShareUserId={setShareUserId}
          pendingKeyChange={pendingKeyChange}
          busy={busy}
          onGenerateKeys={handleGenerateKeys}
          onUnlockKeys={handleUnlockKeys}
          onRecoverKeys={handleRecoverKeys}
          onSelectFileRow={(id) => void handleSelectFileRow(id)}
          onUpload={handleUpload}
          onDownload={handleDownload}
          onDelete={handleDelete}
          onShare={handleShare}
          onRevokeRecipient={(fid, fpr) => void handleRevokeRecipient(fid, fpr)}
        />
      )}

      {nav === "migration" && (
        <MigrationView
          legacyFiles={legacyFiles}
          migrationMode={migrationMode}
          setMigrationMode={setMigrationMode}
          legacyPassphrase={legacyPassphrase}
          setLegacyPassphrase={setLegacyPassphrase}
          hasLegacyKey={Boolean(legacyIdentity)}
          hasTargetKey={vaultIdentity?.suite === "V1"}
          migrationLog={migrationLog}
          busy={busy}
          onLoadLegacyKey={async () => {
            if (vaultIdentity?.suite === "C1") {
              setLegacyIdentity(vaultIdentity);
              setInfoNotice("Captured active C1 key as source. Unlock a V1 target key in Vault next.");
              return;
            }
            if (!accessToken || !legacyPassphrase) {
              setErrorBox({ title: "Missing C1 passphrase", detail: "Sign in and enter the passphrase for your stored legacy C1 key." });
              return;
            }
            setErrorBox(null);
            setBusy(true);
            try {
              const kRes = await fetch("/api/v1/keys/me?suite=C1", { headers: authHeaders() });
              const bundle = await kRes.json();
              if (!kRes.ok) {
                setErrorBox({ title: bundle.title ?? "Legacy C1 key not found", detail: bundle.detail, error_id: bundle.error_id });
                return;
              }
              const un = await runWorker({ id: Date.now(), type: "unlock", bundle, passphrase: legacyPassphrase });
              if (!un.ok || un.type !== "unlock") {
                setErrorBox({ title: "Legacy unlock failed", detail: !un.ok ? un.error : "Wrong C1 passphrase." });
                return;
              }
              setLegacyIdentity(un.identity);
              setLegacyPassphrase("");
              setInfoNotice(`Unlocked stored legacy C1 key (${un.identity.fpr.slice(0, 12)}…). Ready to migrate.`);
            } finally {
              setBusy(false);
            }
          }}
          onRunMigration={handleRunMigration}
        />
      )}

      {nav === "scanner" && (
        <ScannerView
          scanType={scanType}
          setScanType={setScanType}
          scanTarget={scanTarget}
          setScanTarget={setScanTarget}
          repoZip={repoZip}
          setRepoZip={setRepoZip}
          authorized={authorized}
          setAuthorized={setAuthorized}
          lifetimeY={lifetimeY}
          setLifetimeY={setLifetimeY}
          migrationY={migrationY}
          setMigrationY={setMigrationY}
          horizonY={horizonY}
          setHorizonY={setHorizonY}
          scanResult={scanResult}
          cbomDiff={cbomDiff}
          busy={busy}
          onRunScan={handleRunScan}
          onDownloadCbom={handleDownloadCbom}
          onBaselineDiff={async (file) => {
            if (!file || !scanResult?.findings) return;
            try {
              setCbomDiff(diffCbomFindings(JSON.parse(await file.text()), scanResult.findings));
            } catch {
              setErrorBox({ title: "Invalid baseline JSON", detail: "Select a valid CycloneDX 1.7 CBOM JSON file." });
            }
          }}
        />
      )}

      {nav === "lab" && (
        <LabView
          benchIter={benchIter}
          setBenchIter={setBenchIter}
          browserBenchRows={browserBenchRows}
          serverBenchRows={serverBenchRows}
          serverBenchEnv={serverBenchEnv}
          telemetryRows={telemetryRows}
          telemetryState={telemetryState}
          telemetryTime={telemetryTime}
          userRole={userRole}
          busy={busy}
          onBrowserBench={handleBrowserBench}
          onServerBench={handleServerBench}
          onRefreshTelemetry={() => void refreshTelemetry()}
        />
      )}

      {nav === "settings" && (
        <SettingsView
          authTab={authTab}
          setAuthTab={setAuthTab}
          email={email}
          setEmail={setEmail}
          password={password}
          setPassword={setPassword}
          userRole={userRole}
          tokenMode={tokenMode}
          targetMode={targetMode}
          setTargetMode={setTargetMode}
          minMode={minMode}
          setMinMode={setMinMode}
          modeRevision={modeRevision}
          busy={busy}
          onAuthSubmit={handleAuthSubmit}
          onApplyMode={handleApplyCryptoMode}
        />
      )}
    </AppShell>
  );
}
