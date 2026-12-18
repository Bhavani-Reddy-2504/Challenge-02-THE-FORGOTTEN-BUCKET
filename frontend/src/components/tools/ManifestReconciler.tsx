import React, { useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, Database, Network, Search } from "lucide-react";
import { postToolQuery, SessionState } from "../../api/client";

interface Props {
  session: SessionState;
  onSubmitStage: (stage: number, answers: Record<string, string>) => Promise<{ accepted: boolean; message: string }>;
}

interface ManifestRow {
  id: number;
  batch_id: string;
  source_format: string;
  bucket_name: string;
  prefix: string;
  status: string;
  expected_objects: number;
  migrated_objects: number;
  checksum_status: string;
  notes: string;
}

interface BucketRow {
  bucket_name: string;
  region: string;
  migration_status: string;
  object_ownership: string;
  notes: string;
}

interface TopologyRow {
  ap_arn: string;
  ap_name: string;
  bucket_name: string;
  vpc_id: string;
  vpce_id: string;
  network_origin: string;
  kms_key_id: string;
  replication_target: string;
  lifecycle_state: string;
  notes: string;
}

export const ManifestReconciler: React.FC<Props> = ({ session, onSubmitStage }) => {
  const [tab, setTab] = useState<"manifests" | "buckets" | "topology">("manifests");
  const [manifests, setManifests] = useState<ManifestRow[]>([]);
  const [mCursor, setMCursor] = useState<string | null>(null);
  const [bucketFilter, setBucketFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

  const [buckets, setBuckets] = useState<BucketRow[]>([]);
  const [bCursor, setBCursor] = useState<string | null>(null);
  const [bSearch, setBSearch] = useState("");

  const [topology, setTopology] = useState<TopologyRow[]>([]);
  const [tCursor, setTCursor] = useState<string | null>(null);
  const [tSearch, setTSearch] = useState("");

  const [errMsg, setErrMsg] = useState<string | null>(null);

  const [shadowBucket, setShadowBucket] = useState("");
  const [skippedPrefix, setSkippedPrefix] = useState("");
  const [apArn, setApArn] = useState("");
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  const loadManifests = async (cursor: string | null = null) => {
    setErrMsg(null);
    try {
      const res = await postToolQuery<{ items: ManifestRow[]; next_cursor: string | null }>(
        session,
        "/api/layer1/manifests",
        { bucket_name: bucketFilter, status_filter: statusFilter, page_size: 15, cursor }
      );
      setManifests(cursor ? [...manifests, ...res.items] : res.items);
      setMCursor(res.next_cursor);
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Query error");
    }
  };

  const loadBuckets = async (cursor: string | null = null) => {
    setErrMsg(null);
    try {
      const res = await postToolQuery<{ buckets: BucketRow[]; next_cursor: string | null }>(
        session,
        "/api/layer1/buckets",
        { bucket_name: bSearch, page_size: 15, cursor }
      );
      setBuckets(cursor ? [...buckets, ...res.buckets] : res.buckets);
      setBCursor(res.next_cursor);
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Bucket query error");
    }
  };

  const loadTopology = async (cursor: string | null = null) => {
    setErrMsg(null);
    try {
      const res = await postToolQuery<{ access_points: TopologyRow[]; next_cursor: string | null }>(
        session,
        "/api/layer1/topology",
        { bucket_name: tSearch, page_size: 15, cursor }
      );
      setTopology(cursor ? [...topology, ...res.access_points] : res.access_points);
      setTCursor(res.next_cursor);
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Topology query error");
    }
  };

  useEffect(() => {
    loadManifests(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleStage1 = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      const r = await onSubmitStage(1, { shadow_bucket: shadowBucket, skipped_prefix: skippedPrefix });
      setFeedback({ ok: r.accepted, msg: r.message });
    } catch (err) {
      setFeedback({ ok: false, msg: err instanceof Error ? err.message : "Submission error" });
    }
  };

  const handleStage2 = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      const r = await onSubmitStage(2, { access_point_arn: apArn });
      setFeedback({ ok: r.accepted, msg: r.message });
    } catch (err) {
      setFeedback({ ok: false, msg: err instanceof Error ? err.message : "Submission error" });
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-2 border-b border-teal-800/50 pb-3">
        <button
          onClick={() => setTab("manifests")}
          className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-mono ${
            tab === "manifests" ? "bg-teal-700/60 text-cyan-200 border border-cyan-400/50" : "bg-slate-900 text-slate-300"
          }`}
        >
          <Search className="h-3.5 w-3.5" /> Migration Manifests
        </button>
        <button
          onClick={() => {
            setTab("buckets");
            if (buckets.length === 0) loadBuckets(null);
          }}
          className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-mono ${
            tab === "buckets" ? "bg-teal-700/60 text-cyan-200 border border-cyan-400/50" : "bg-slate-900 text-slate-300"
          }`}
        >
          <Database className="h-3.5 w-3.5" /> Bucket Inventory
        </button>
        <button
          onClick={() => {
            setTab("topology");
            if (topology.length === 0) loadTopology(null);
          }}
          className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-mono ${
            tab === "topology" ? "bg-teal-700/60 text-cyan-200 border border-cyan-400/50" : "bg-slate-900 text-slate-300"
          }`}
        >
          <Network className="h-3.5 w-3.5" /> KMS / Replication / APs
        </button>
      </div>

      {errMsg && <div className="rounded-lg border border-red-500/40 bg-red-950/40 p-2.5 text-xs text-red-200">{errMsg}</div>}

      {tab === "manifests" && (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <input
              value={bucketFilter}
              onChange={(e) => setBucketFilter(e.target.value)}
              placeholder="Filter by bucket name..."
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-slate-100"
            />
            <input
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              placeholder="Filter status (e.g. deferred)..."
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-slate-100"
            />
            <button
              onClick={() => loadManifests(null)}
              className="rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-teal-600"
            >
              Reconcile
            </button>
          </div>
          <div className="max-h-60 overflow-auto rounded-lg border border-slate-800">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-900/90 text-cyan-300 sticky top-0">
                <tr>
                  <th className="p-2">Batch</th>
                  <th className="p-2">Bucket</th>
                  <th className="p-2">Prefix</th>
                  <th className="p-2">Migrated</th>
                  <th className="p-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {manifests.map((m) => (
                  <tr key={m.id} className="hover:bg-slate-900/40">
                    <td className="p-2 text-slate-300">{m.batch_id} ({m.source_format})</td>
                    <td className="p-2 text-cyan-200">{m.bucket_name}</td>
                    <td className="p-2 text-amber-200">{m.prefix}</td>
                    <td className="p-2">{m.migrated_objects}/{m.expected_objects}</td>
                    <td className="p-2">
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px]">{m.status}</span>
                      <div className="mt-1 text-[10px] text-slate-400">{m.notes}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {mCursor && (
            <button
              onClick={() => loadManifests(mCursor)}
              className="rounded border border-cyan-500/40 px-3 py-1 text-xs font-mono text-cyan-300 hover:bg-cyan-950/40"
            >
              Load Next Page (Single-Use Cursor)
            </button>
          )}
        </div>
      )}

      {tab === "buckets" && (
        <div className="space-y-3">
          <div className="flex gap-2">
            <input
              value={bSearch}
              onChange={(e) => setBSearch(e.target.value)}
              placeholder="Filter bucket name..."
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono"
            />
            <button onClick={() => loadBuckets(null)} className="rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-semibold text-white">
              Search
            </button>
          </div>
          <div className="max-h-60 overflow-auto space-y-2">
            {buckets.map((b) => (
              <div key={b.bucket_name} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
                <div className="flex justify-between font-mono">
                  <span className="text-cyan-300 font-semibold">{b.bucket_name}</span>
                  <span className="text-teal-300">{b.region} · {b.migration_status}</span>
                </div>
                <div className="mt-1 text-slate-400">{b.notes} (Ownership: {b.object_ownership})</div>
              </div>
            ))}
          </div>
          {bCursor && (
            <button onClick={() => loadBuckets(bCursor)} className="rounded border border-cyan-500/40 px-3 py-1 text-xs font-mono text-cyan-300">
              Load Next Buckets
            </button>
          )}
        </div>
      )}

      {tab === "topology" && (
        <div className="space-y-3">
          <div className="flex gap-2">
            <input
              value={tSearch}
              onChange={(e) => setTSearch(e.target.value)}
              placeholder="Filter by attached bucket..."
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono"
            />
            <button onClick={() => loadTopology(null)} className="rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-semibold text-white">
              Filter Topology
            </button>
          </div>
          <div className="max-h-60 overflow-auto space-y-2">
            {topology.map((ap) => (
              <div key={ap.ap_arn} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs font-mono">
                <div className="flex flex-wrap justify-between gap-2">
                  <span className="text-cyan-300 break-all">{ap.ap_arn}</span>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-amber-300">{ap.lifecycle_state}</span>
                </div>
                <div className="mt-1.5 text-slate-300">
                  Bucket: {ap.bucket_name} | VPCE: {ap.vpce_id} | KMS: {ap.kms_key_id}
                </div>
                <div className="mt-1 text-slate-400 font-sans">{ap.notes}</div>
              </div>
            ))}
          </div>
          {tCursor && (
            <button onClick={() => loadTopology(tCursor)} className="rounded border border-cyan-500/40 px-3 py-1 text-xs font-mono text-cyan-300">
              Load Next Access Points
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
        <form onSubmit={handleStage1} className="rounded-xl border border-teal-800/50 bg-slate-950/70 p-3.5 space-y-2.5">
          <div className="text-xs font-mono uppercase text-cyan-300">
            Stage 1 — Identify Unmigrated Shadow Bucket & Prefix
          </div>
          <input
            value={shadowBucket}
            onChange={(e) => setShadowBucket(e.target.value)}
            placeholder="Shadow Bucket Name"
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
            required
          />
          <input
            value={skippedPrefix}
            onChange={(e) => setSkippedPrefix(e.target.value)}
            placeholder="Skipped Prefix (e.g. folder/sub/)"
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono"
            required
          />
          <button
            type="submit"
            className="w-full rounded-lg bg-teal-600 py-1.5 text-xs font-semibold text-white hover:bg-teal-500"
          >
            {session.unlocked_stage > 1 ? "Stage 1 Verified ✓" : "Verify Stage 1"}
          </button>
        </form>

        <form onSubmit={handleStage2} className="rounded-xl border border-teal-800/50 bg-slate-950/70 p-3.5 space-y-2.5">
          <div className="text-xs font-mono uppercase text-cyan-300">
            Stage 2 — Isolate Orphaned Access Point ARN
          </div>
          <input
            value={apArn}
            onChange={(e) => setApArn(e.target.value)}
            placeholder="arn:aws:s3:..."
            disabled={session.unlocked_stage < 2}
            className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-mono disabled:opacity-40"
            required
          />
          <button
            type="submit"
            disabled={session.unlocked_stage < 2}
            className="w-full rounded-lg bg-cyan-700 py-1.5 text-xs font-semibold text-white hover:bg-cyan-600 disabled:opacity-40"
          >
            {session.unlocked_stage > 2 ? "Stage 2 Verified ✓ (Layer 2 Unlocked)" : "Verify Stage 2 & Dive"}
          </button>
        </form>
      </div>
    </div>
  );
};
