import React, { useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, Eye, FileSearch, RefreshCw, ShieldAlert } from "lucide-react";
import { fetchVisualProofBlobUrl, postToolQuery, SessionState } from "../../api/client";

interface Props {
  session: SessionState;
  onSubmitStage: (stage: number, answers: Record<string, string>) => Promise<{ accepted: boolean; message: string }>;
}

interface PolicyBundle {
  bucket_name: string;
  object_ownership: string;
  block_public_access: Record<string, boolean>;
  bucket_policy: unknown;
  access_points: Array<{
    ap_arn: string;
    ap_name: string;
    vpce_id: string;
    network_origin: string;
    ap_policy: unknown;
  }>;
}

interface AuditRecord {
  record_uid: string;
  bucket_name: string;
  object_key: string;
  version_id: string;
  request_id: string;
  access_point: string;
  requester_arn: string;
  classification: string;
  accessed_at: string;
  notes: string;
}

export const PolicyEvaluator: React.FC<Props> = ({ session, onSubmitStage }) => {
  const [bundleBucket, setBundleBucket] = useState("");
  const [bundle, setBundle] = useState<PolicyBundle | null>(null);
  const [objectKey, setObjectKey] = useState("");
  const [principalArn, setPrincipalArn] = useState("");
  const [action, setAction] = useState("s3:GetObject");
  const [viaAp, setViaAp] = useState("");
  const [sourceVpce, setSourceVpce] = useState("");
  const [orgId, setOrgId] = useState("");
  const [aclHeader, setAclHeader] = useState("private");
  const [evalResult, setEvalResult] = useState<Record<string, unknown> | null>(null);

  const [records, setRecords] = useState<AuditRecord[]>([]);
  const [recAp, setRecAp] = useState("");
  const [recReqId, setRecReqId] = useState("");
  const [errMsg, setErrMsg] = useState<string | null>(null);

  // Free-form Stage 5 proof tuple (zero dropdown hints)
  const [proofSid, setProofSid] = useState("");
  const [proofAction, setProofAction] = useState("");
  const [proofVpce, setProofVpce] = useState("");
  const [proofOrg, setProofOrg] = useState("");

  const [recordUid, setRecordUid] = useState("");
  const [visualCode, setVisualCode] = useState("");
  const [visualImgUrl, setVisualImgUrl] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  const loadVisualProof = async () => {
    try {
      const url = await fetchVisualProofBlobUrl(session);
      setVisualImgUrl((prev) => {
        if (prev) URL.revokeObjectURL(prev);
        return url;
      });
    } catch {
      // ignore if locked
    }
  };

  useEffect(() => {
    if (session.unlocked_stage >= 5) {
      loadVisualProof();
    }
    return () => {
      setVisualImgUrl((prev) => {
        if (prev) URL.revokeObjectURL(prev);
        return null;
      });
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.unlocked_stage]);

  const loadPolicies = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrMsg(null);
    try {
      const res = await postToolQuery<PolicyBundle>(session, "/api/layer3/policies", {
        bucket_name: bundleBucket,
      });
      setBundle(res);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "Failed to load policies");
    }
  };

  const runSimulation = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrMsg(null);
    try {
      const res = await postToolQuery<Record<string, unknown>>(session, "/api/layer3/evaluate", {
        bucket_name: bundleBucket,
        object_key: objectKey,
        principal_arn: principalArn,
        action,
        via_access_point: viaAp || null,
        source_vpce: sourceVpce,
        principal_org_id: orgId,
        acl_header: aclHeader,
      });
      setEvalResult(res);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "Simulation error");
    }
  };

  const searchRecords = async () => {
    setErrMsg(null);
    try {
      const res = await postToolQuery<{ items: AuditRecord[] }>(session, "/api/layer3/records", {
        access_point: recAp,
        request_id: recReqId,
        version_id: "",
        page_size: 15,
      });
      setRecords(res.items);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "Record query error");
    }
  };

  const handleStage5 = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      const r = await onSubmitStage(5, {
        policy_sid: proofSid,
        action: proofAction,
        source_vpce: proofVpce,
        principal_org_id: proofOrg,
      });
      setFeedback({ ok: r.accepted, msg: r.message });
    } catch (err) {
      setFeedback({ ok: false, msg: err instanceof Error ? err.message : "Error" });
    }
  };

  const handleStage6 = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      const r = await onSubmitStage(6, {
        record_uid: recordUid,
        visual_confirm_code: visualCode,
      });
      setFeedback({ ok: r.accepted, msg: r.message });
    } catch (err) {
      setFeedback({ ok: false, msg: err instanceof Error ? err.message : "Error" });
    }
  };

  return (
    <div className="space-y-5">
      {errMsg && <div className="rounded-lg border border-red-500/40 bg-red-950/40 p-2.5 text-xs text-red-200">{errMsg}</div>}

      <form onSubmit={loadPolicies} className="flex gap-2">
        <input
          value={bundleBucket}
          onChange={(e) => setBundleBucket(e.target.value)}
          placeholder="Target bucket name (from Stage 1)"
          className="flex-1 rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono"
          required
        />
        <button type="submit" className="rounded-lg bg-teal-700 px-3.5 py-1.5 text-xs font-semibold text-white">
          Fetch Bucket & AP Policies
        </button>
      </form>

      {bundle && (
        <details open className="rounded-xl border border-slate-800 bg-slate-950/80 p-3 text-xs">
          <summary className="cursor-pointer font-mono text-cyan-300">
            Bucket Policy, BPA, Object Ownership ({bundle.object_ownership}) & Access Point Policies
          </summary>
          <pre className="mt-2 max-h-48 overflow-auto rounded bg-slate-900 p-2 text-[11px] text-slate-300">
            {JSON.stringify(bundle, null, 2)}
          </pre>
        </details>
      )}

      <form onSubmit={runSimulation} className="rounded-xl border border-teal-800/50 bg-slate-950/70 p-3.5 space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-mono text-cyan-300">
          <ShieldAlert className="h-4 w-4" /> Interactive S3 Policy / Access Point Conflict Simulator
        </div>
        <div className="grid gap-2 md:grid-cols-2">
          <input
            value={objectKey}
            onChange={(e) => setObjectKey(e.target.value)}
            placeholder="Target Object Key (from Stage 3)"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono md:col-span-2"
            required
          />
          <input
            value={principalArn}
            onChange={(e) => setPrincipalArn(e.target.value)}
            placeholder="Principal ARN (from Stage 4)"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
            required
          />
          <select
            value={action}
            onChange={(e) => setAction(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
          >
            <option value="s3:GetObject">s3:GetObject</option>
            <option value="s3:GetObjectVersion">s3:GetObjectVersion</option>
            <option value="s3:PutObject">s3:PutObject</option>
            <option value="s3:DeleteObjectVersion">s3:DeleteObjectVersion</option>
          </select>
          <input
            value={viaAp}
            onChange={(e) => setViaAp(e.target.value)}
            placeholder="Access Point ARN (optional)"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
          />
          <input
            value={sourceVpce}
            onChange={(e) => setSourceVpce(e.target.value)}
            placeholder="aws:SourceVpce (e.g. vpce-...)"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
          />
          <input
            value={orgId}
            onChange={(e) => setOrgId(e.target.value)}
            placeholder="aws:PrincipalOrgID"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
          />
          <input
            value={aclHeader}
            onChange={(e) => setAclHeader(e.target.value)}
            placeholder="ACL (private / public-read)"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
          />
        </div>
        <button type="submit" className="rounded-lg bg-teal-700 px-4 py-1.5 text-xs font-semibold text-white">
          Evaluate S3 Authorization Path
        </button>

        {evalResult && (
          <pre className="max-h-44 overflow-auto rounded-lg border border-slate-800 bg-slate-900 p-2.5 text-[11px] font-mono text-cyan-200">
            {JSON.stringify(evalResult, null, 2)}
          </pre>
        )}
      </form>

      <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5 space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-mono text-cyan-300">
          <FileSearch className="h-4 w-4" /> Compromised Record Access Index
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={recAp}
            onChange={(e) => setRecAp(e.target.value)}
            placeholder="Filter Access Point name"
            className="flex-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
          />
          <input
            value={recReqId}
            onChange={(e) => setRecReqId(e.target.value)}
            placeholder="Filter RequestId"
            className="flex-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
          />
          <button
            onClick={searchRecords}
            className="rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-semibold text-white"
          >
            Filter Records
          </button>
        </div>
        {records.length > 0 && (
          <div className="max-h-40 overflow-auto space-y-1.5">
            {records.map((rec) => (
              <div key={rec.record_uid} className="rounded border border-slate-800 bg-slate-900/70 p-2 text-xs font-mono">
                <span className="text-amber-300 font-semibold">{rec.record_uid}</span> · {rec.classification} ·{" "}
                <span className="text-cyan-300">{rec.request_id}</span>
                <div className="text-[11px] text-slate-400 font-sans mt-0.5">{rec.notes}</div>
              </div>
            ))}
          </div>
        )}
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

      <div className="grid gap-4 md:grid-cols-2">
        <form onSubmit={handleStage5} className="rounded-xl border border-teal-800/50 bg-slate-950/70 p-3.5 space-y-2">
          <div className="text-xs font-mono uppercase text-cyan-300">
            Stage 5 — Submit Offending Access Point Policy Proof
          </div>
          <input
            value={proofSid}
            onChange={(e) => setProofSid(e.target.value)}
            placeholder="Offending Access Point Policy Sid"
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
            required
          />
          <input
            value={proofAction}
            onChange={(e) => setProofAction(e.target.value)}
            placeholder="Permitted S3 Action (e.g. s3:...)"
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
            required
          />
          <input
            value={proofVpce}
            onChange={(e) => setProofVpce(e.target.value)}
            placeholder="Condition aws:SourceVpce"
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
            required
          />
          <input
            value={proofOrg}
            onChange={(e) => setProofOrg(e.target.value)}
            placeholder="Condition aws:PrincipalOrgID"
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
            required
          />
          <button type="submit" className="w-full rounded-lg bg-teal-600 py-1.5 text-xs font-semibold text-white">
            {session.unlocked_stage > 5 ? "Stage 5 Verified ✓" : "Verify Stage 5 Proof"}
          </button>
        </form>

        <form onSubmit={handleStage6} className="rounded-xl border border-teal-800/50 bg-slate-950/70 p-3.5 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase text-cyan-300">
              Stage 6 — Isolate Record &amp; Visual Checkpoint
            </span>
            <button
              type="button"
              onClick={loadVisualProof}
              disabled={session.unlocked_stage < 5}
              title="Refresh Visual Checkpoint"
              className="text-cyan-400 hover:text-cyan-200 disabled:opacity-40"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
          <input
            value={recordUid}
            onChange={(e) => setRecordUid(e.target.value)}
            placeholder="record_uid (e.g. REC-...)"
            disabled={session.unlocked_stage < 6}
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono disabled:opacity-40"
            required
          />
          {visualImgUrl && (
            <div className="space-y-1.5 rounded border border-slate-800 bg-slate-900/80 p-2">
              <div className="flex items-center gap-1.5 text-[10px] font-mono text-teal-300">
                <Eye className="h-3 w-3" /> Read 6-char Visual Topology Code:
              </div>
              <img
                src={visualImgUrl}
                alt="Pelagic visual forensic confirmation checkpoint"
                className="h-16 w-auto rounded border border-cyan-500/30"
              />
            </div>
          )}
          <input
            value={visualCode}
            onChange={(e) => setVisualCode(e.target.value)}
            placeholder="visual_confirm_code (6 chars)"
            disabled={session.unlocked_stage < 6}
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono uppercase disabled:opacity-40"
            required
          />
          <button
            type="submit"
            disabled={session.unlocked_stage < 6}
            className="w-full rounded-lg bg-cyan-700 py-1.5 text-xs font-semibold text-white disabled:opacity-40"
          >
            {session.unlocked_stage > 6 ? "Stage 6 Verified ✓ (Layer 4 Unlocked)" : "Verify Stage 6 & Dive"}
          </button>
        </form>
      </div>
    </div>
  );
};
