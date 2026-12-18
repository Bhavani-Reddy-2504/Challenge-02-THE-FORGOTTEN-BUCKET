import React, { useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, Clock, FileDiff } from "lucide-react";
import { postToolQuery, SessionState } from "../../api/client";

interface Props {
  session: SessionState;
  onSubmitStage: (stage: number, answers: Record<string, string>) => Promise<{ accepted: boolean; message: string }>;
}

interface VersionRow {
  id: number;
  bucket_name: string;
  object_key: string;
  version_id: string;
  is_latest: number;
  is_delete_marker: number;
  etag: string;
  size_bytes: number;
  last_modified: string;
  storage_class: string;
  anomaly_note: string;
}

interface LogRow {
  id: number;
  request_id: string;
  timestamp: string;
  bucket_name: string;
  requester_arn: string;
  operation: string;
  object_key: string;
  version_id: string;
  http_status: number;
  error_code: string;
  bytes_sent: number;
  vpce_id: string;
  access_point: string;
}

export const VersionTimeTraveler: React.FC<Props> = ({ session, onSubmitStage }) => {
  const [tab, setTab] = useState<"versions" | "logs">("versions");
  const [versions, setVersions] = useState<VersionRow[]>([]);
  const [vCursor, setVCursor] = useState<string | null>(null);
  const [versionBucket, setVersionBucket] = useState("");
  const [keyFilter, setKeyFilter] = useState("");

  const [logs, setLogs] = useState<LogRow[]>([]);
  const [lCursor, setLCursor] = useState<string | null>(null);
  const [logBucket, setLogBucket] = useState("");
  const [logStart, setLogStart] = useState("");
  const [logEnd, setLogEnd] = useState("");
  const [logKey, setLogKey] = useState("");
  const [errMsg, setErrMsg] = useState<string | null>(null);

  // Stage 3
  const [objectKey, setObjectKey] = useState("");
  const [versionId, setVersionId] = useState("");
  const [deletionWindow, setDeletionWindow] = useState("");
  // Stage 4
  const [requesterArn, setRequesterArn] = useState("");
  const [requestId, setRequestId] = useState("");
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  const fetchVersions = async (cursor: string | null = null) => {
    setErrMsg(null);
    try {
      const r = await postToolQuery<{ items: VersionRow[]; next_cursor: string | null }>(
        session,
        "/api/layer2/versions",
        { bucket_name: versionBucket, object_key: keyFilter, include_delete_markers: true, page_size: 12, cursor }
      );
      setVersions(cursor ? [...versions, ...r.items] : r.items);
      setVCursor(r.next_cursor);
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Version query failed");
    }
  };

  const fetchLogs = async (cursor: string | null = null) => {
    setErrMsg(null);
    try {
      const r = await postToolQuery<{ items: LogRow[]; next_cursor: string | null }>(
        session,
        "/api/layer2/logs",
        {
          bucket_name: logBucket,
          object_key: logKey,
          start_ts: logStart,
          end_ts: logEnd,
          page_size: 20,
          cursor,
        }
      );
      setLogs(cursor ? [...logs, ...r.items] : r.items);
      setLCursor(r.next_cursor);
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Log query failed");
    }
  };

  useEffect(() => {
    fetchVersions(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleStage3 = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      const r = await onSubmitStage(3, {
        object_key: objectKey,
        version_id: versionId,
        deletion_window: deletionWindow,
      });
      setFeedback({ ok: r.accepted, msg: r.message });
    } catch (err) {
      setFeedback({ ok: false, msg: err instanceof Error ? err.message : "Error" });
    }
  };

  const handleStage4 = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      const r = await onSubmitStage(4, {
        requester_arn: requesterArn,
        request_id: requestId,
      });
      setFeedback({ ok: r.accepted, msg: r.message });
    } catch (err) {
      setFeedback({ ok: false, msg: err instanceof Error ? err.message : "Error" });
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-2 border-b border-teal-800/50 pb-3">
        <button
          onClick={() => setTab("versions")}
          className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-mono ${
            tab === "versions" ? "bg-teal-700/60 text-cyan-200 border border-cyan-400/50" : "bg-slate-900 text-slate-300"
          }`}
        >
          <FileDiff className="h-3.5 w-3.5" /> Object Version Timeline
        </button>
        <button
          onClick={() => {
            setTab("logs");
            if (logs.length === 0) fetchLogs(null);
          }}
          className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-mono ${
            tab === "logs" ? "bg-teal-700/60 text-cyan-200 border border-cyan-400/50" : "bg-slate-900 text-slate-300"
          }`}
        >
          <Clock className="h-3.5 w-3.5" /> S3 Server Access Logs
        </button>
      </div>

      {errMsg && <div className="rounded-lg border border-red-500/40 bg-red-950/40 p-2.5 text-xs text-red-200">{errMsg}</div>}

      {tab === "versions" && (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <input
              value={versionBucket}
              onChange={(e) => setVersionBucket(e.target.value)}
              placeholder="Bucket name (from Stage 1)..."
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono"
            />
            <input
              value={keyFilter}
              onChange={(e) => setKeyFilter(e.target.value)}
              placeholder="Filter object key or prefix..."
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono"
            />
            <button
              onClick={() => fetchVersions(null)}
              className="rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-teal-600"
            >
              Time-Travel
            </button>
          </div>
          <div className="max-h-60 overflow-auto rounded-lg border border-slate-800">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-900 text-cyan-300 sticky top-0">
                <tr>
                  <th className="p-2">Object Key</th>
                  <th className="p-2">VersionId</th>
                  <th className="p-2">Flags</th>
                  <th className="p-2">ETag / Size</th>
                  <th className="p-2">LastModified</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {versions.map((v) => (
                  <tr key={v.id} className="hover:bg-slate-900/40">
                    <td className="p-2 text-cyan-200 break-all">{v.object_key}</td>
                    <td className="p-2 text-amber-200">{v.version_id}</td>
                    <td className="p-2">
                      {v.is_delete_marker ? (
                        <span className="rounded bg-rose-900/60 px-1.5 py-0.5 text-[10px] text-rose-200">DELETE_MARKER</span>
                      ) : (
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px]">
                          {v.is_latest ? "LATEST" : "HISTORICAL"}
                        </span>
                      )}
                    </td>
                    <td className="p-2 text-[11px]">
                      <div>{v.etag}</div>
                      <div className="text-slate-400">{v.size_bytes} B</div>
                    </td>
                    <td className="p-2 text-[11px] text-slate-300">{v.last_modified}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {vCursor && (
            <button
              onClick={() => fetchVersions(vCursor)}
              className="rounded border border-cyan-500/40 px-3 py-1 text-xs font-mono text-cyan-300"
            >
              Next Version Page
            </button>
          )}
        </div>
      )}

      {tab === "logs" && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
            <input
              value={logBucket}
              onChange={(e) => setLogBucket(e.target.value)}
              placeholder="Bucket"
              className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs font-mono"
            />
            <input
              value={logKey}
              onChange={(e) => setLogKey(e.target.value)}
              placeholder="Object Key filter"
              className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs font-mono"
            />
            <input
              value={logStart}
              onChange={(e) => setLogStart(e.target.value)}
              placeholder="Start ISO TS"
              className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs font-mono"
            />
            <input
              value={logEnd}
              onChange={(e) => setLogEnd(e.target.value)}
              placeholder="End ISO TS"
              className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs font-mono"
            />
          </div>
          <button
            onClick={() => fetchLogs(null)}
            className="rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-teal-600"
          >
            Search Access Logs (Max 20/page)
          </button>
          <div className="max-h-60 overflow-auto rounded-lg border border-slate-800">
            <table className="w-full text-left text-[11px] font-mono">
              <thead className="bg-slate-900 text-cyan-300 sticky top-0">
                <tr>
                  <th className="p-2">Timestamp</th>
                  <th className="p-2">RequestId</th>
                  <th className="p-2">Requester</th>
                  <th className="p-2">Op / Status</th>
                  <th className="p-2">Key / VersionId</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {logs.map((l) => (
                  <tr key={l.id} className="hover:bg-slate-900/40">
                    <td className="p-2 text-slate-300">{l.timestamp}</td>
                    <td className="p-2 text-amber-200">{l.request_id}</td>
                    <td className="p-2 text-cyan-200 break-all">{l.requester_arn}</td>
                    <td className="p-2">
                      {l.operation} ({l.http_status})
                    </td>
                    <td className="p-2 break-all">
                      <div>{l.object_key}</div>
                      <div className="text-slate-400">vid: {l.version_id} | ap: {l.access_point}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {lCursor && (
            <button
              onClick={() => fetchLogs(lCursor)}
              className="rounded border border-cyan-500/40 px-3 py-1 text-xs font-mono text-cyan-300"
            >
              Load Next 20 Log Entries
            </button>
          )}
        </div>
      )}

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
        <form onSubmit={handleStage3} className="rounded-xl border border-teal-800/50 bg-slate-950/70 p-3.5 space-y-2">
          <div className="text-xs font-mono uppercase text-cyan-300">Stage 3 — Recover Soft-Deleted Version</div>
          <input
            value={objectKey}
            onChange={(e) => setObjectKey(e.target.value)}
            placeholder="Target Object Key"
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
            required
          />
          <input
            value={versionId}
            onChange={(e) => setVersionId(e.target.value)}
            placeholder="Anomalous VersionId"
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
            required
          />
          <input
            value={deletionWindow}
            onChange={(e) => setDeletionWindow(e.target.value)}
            placeholder="DeleteMarker Timestamp (ISO-8601 Z)"
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
            required
          />
          <button type="submit" className="w-full rounded-lg bg-teal-600 py-1.5 text-xs font-semibold text-white">
            {session.unlocked_stage > 3 ? "Stage 3 Verified ✓" : "Verify Stage 3"}
          </button>
        </form>

        <form onSubmit={handleStage4} className="rounded-xl border border-teal-800/50 bg-slate-950/70 p-3.5 space-y-2">
          <div className="text-xs font-mono uppercase text-cyan-300">Stage 4 — Isolate Exfiltration Request</div>
          <input
            value={requesterArn}
            onChange={(e) => setRequesterArn(e.target.value)}
            placeholder="Anomalous Requester ARN"
            disabled={session.unlocked_stage < 4}
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono disabled:opacity-40"
            required
          />
          <input
            value={requestId}
            onChange={(e) => setRequestId(e.target.value)}
            placeholder="Exfiltration RequestId"
            disabled={session.unlocked_stage < 4}
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono disabled:opacity-40"
            required
          />
          <button
            type="submit"
            disabled={session.unlocked_stage < 4}
            className="w-full rounded-lg bg-cyan-700 py-1.5 text-xs font-semibold text-white disabled:opacity-40"
          >
            {session.unlocked_stage > 4 ? "Stage 4 Verified ✓ (Layer 3 Unlocked)" : "Verify Stage 4 & Dive"}
          </button>
        </form>
      </div>
    </div>
  );
};
