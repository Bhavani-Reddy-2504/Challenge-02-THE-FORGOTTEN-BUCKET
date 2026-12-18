import React, { useEffect, useState } from "react";
import { AlertCircle, Binary, CheckCircle2, Download, Flag } from "lucide-react";
import { downloadArtifactBlob, getToolResource, SessionState } from "../../api/client";

interface Props {
  session: SessionState;
  onSubmitStage: (
    stage: number,
    answers: Record<string, string>
  ) => Promise<{ accepted: boolean; message: string; flag?: string }>;
}

interface ArtifactMeta {
  filename: string;
  size_bytes: number;
  sha256: string;
}

export const BinaryBlobInspector: React.FC<Props> = ({ session, onSubmitStage }) => {
  const [sessionSeed, setSessionSeed] = useState<string>("");
  const [artifacts, setArtifacts] = useState<ArtifactMeta[]>([]);
  const [evidenceToken, setEvidenceToken] = useState("");
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string; flag?: string } | null>(null);

  useEffect(() => {
    getToolResource<{ session_seed: string; artifacts: ArtifactMeta[] }>(session, "/api/layer4/artifacts")
      .then((r) => {
        setSessionSeed(r.session_seed);
        setArtifacts(r.artifacts);
      })
      .catch((e) => setErrMsg(e instanceof Error ? e.message : "Failed to load artifacts"));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleStage7 = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      const r = await onSubmitStage(7, { evidence_token: evidenceToken });
      setFeedback({ ok: r.accepted, msg: r.message, flag: r.flag });
    } catch (err) {
      setFeedback({ ok: false, msg: err instanceof Error ? err.message : "Submission failed" });
    }
  };

  return (
    <div className="space-y-5">
      {errMsg && <div className="rounded-lg border border-red-500/40 bg-red-950/40 p-2.5 text-xs text-red-200">{errMsg}</div>}

      <div className="rounded-xl border border-teal-800/50 bg-slate-950/70 p-3.5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-mono uppercase text-cyan-300">
            Abyssal Cold Archive — Session-Bound Forensic Shards
          </span>
          {sessionSeed && (
            <span className="rounded border border-cyan-500/40 bg-cyan-950/50 px-2 py-0.5 text-[11px] font-mono text-cyan-200">
              session_seed: {sessionSeed}
            </span>
          )}
        </div>
        <div className="grid gap-2 md:grid-cols-2">
          {artifacts.map((a) => (
            <div
              key={a.filename}
              className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 text-xs font-mono"
            >
              <div>
                <div className="text-cyan-200">{a.filename}</div>
                <div className="text-[10px] text-slate-400">
                  {a.size_bytes} B · {a.sha256.slice(0, 14)}...
                </div>
              </div>
              <button
                onClick={() => downloadArtifactBlob(session, a.filename)}
                className="flex items-center gap-1 rounded bg-teal-700 px-2.5 py-1 text-[11px] text-white hover:bg-teal-600"
              >
                <Download className="h-3.5 w-3.5" /> Fetch
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Offline Binary Format Reference (Zero server-side decryption helper) */}
      <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-3.5 space-y-2 text-xs font-mono">
        <div className="flex items-center gap-2 text-cyan-300">
          <Binary className="h-4 w-4" /> Offline PLGC v2 Multipart Shard Specification
        </div>
        <p className="font-sans text-slate-300 leading-relaxed">
          Extract <code className="text-cyan-200">archive.tar.gz</code> offline to identify which binary shards belong to
          the exfiltrated multipart ETag, then verify &amp; reassemble all ordered fragments locally using your cross-stage keys:
        </p>
        <pre className="overflow-auto rounded-lg bg-slate-900 p-2.5 text-[11px] text-teal-200">
{`Header (70B, big-endian >4sH16s16s32s):
  [0..3]   Magic 'PLGC'
  [4..5]   uint16 part_num
  [6..21]  etag_suffix (UTF-8, null-padded)
  [22..37] 16-byte nonce
  [38..69] 32-byte HMAC-SHA256(key, nonce || plaintext)
  [70..N]  XOR(plaintext, SHA256_CTR(key, nonce, uint32_be(counter)))

Key = SHA256(f"{stage3_version_id}:{stage6_record_uid}:{session_seed}")`}
        </pre>
      </div>

      {feedback && (
        <div
          className={`flex items-center gap-2 rounded-lg border p-2.5 text-xs ${
            feedback.ok
              ? "border-emerald-500/40 bg-emerald-950/40 text-emerald-200"
              : "border-rose-500/40 bg-rose-950/40 text-rose-200"
          }`}
        >
          {feedback.ok ? <CheckCircle2 className="h-4 w-4 shrink-0" /> : <AlertCircle className="h-4 w-4 shrink-0" />}
          <span>{feedback.msg}</span>
        </div>
      )}

      <form onSubmit={handleStage7} className="rounded-xl border border-cyan-500/50 bg-slate-950/80 p-4 space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-mono uppercase text-cyan-300">
          <Flag className="h-4 w-4" /> Stage 7 — Submit Reassembled Evidence Token
        </div>
        <input
          value={evidenceToken}
          onChange={(e) => setEvidenceToken(e.target.value)}
          placeholder="Reassembled evidence_token (EVD-...)"
          className="w-full rounded border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-mono"
          required
        />
        <button type="submit" className="w-full rounded-lg bg-cyan-600 py-2 text-xs font-bold text-white hover:bg-cyan-500">
          Verify Stage 7 &amp; Retrieve BREACH Flag
        </button>
      </form>

      {(session.flag || feedback?.flag) && (
        <div className="rounded-xl border border-emerald-400 bg-emerald-950/60 p-4 text-center">
          <div className="text-xs font-mono uppercase tracking-widest text-emerald-300">
            Investigation Complete — Official Flag
          </div>
          <div className="mt-1.5 font-mono text-base font-bold text-white select-all">
            {session.flag || feedback?.flag}
          </div>
        </div>
      )}
    </div>
  );
};
