import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  initWorkbenchSession,
  resetWorkbenchSession,
  SessionState,
  submitStageAnswers,
} from "../api/client";

export type RenderMode = "3d" | "lite";

export function detectWebGLSupport(): boolean {
  try {
    const canvas = document.createElement("canvas");
    const gl =
      canvas.getContext("webgl2", { failIfMajorPerformanceCaveat: true }) ||
      canvas.getContext("webgl", { failIfMajorPerformanceCaveat: true });
    if (!gl) return false;
    const debugInfo = gl.getExtension("WEBGL_debug_renderer_info");
    if (debugInfo) {
      const renderer = String(gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL) || "").toLowerCase();
      if (renderer.includes("swiftshader") || renderer.includes("llvmpipe") || renderer.includes("software")) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

export function useInvestigation() {
  const [session, setSession] = useState<SessionState | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeLayer, setActiveLayer] = useState<number>(1);
  const [drawerOpen, setDrawerOpen] = useState<boolean>(false);
  const [renderMode, setRenderMode] = useState<RenderMode>(() =>
    detectWebGLSupport() ? "3d" : "lite"
  );

  useEffect(() => {
    let mounted = true;
    initWorkbenchSession()
      .then((s) => {
        if (mounted) {
          setSession(s);
          setLoading(false);
        }
      })
      .catch((err) => {
        if (mounted) {
          setError(err instanceof Error ? err.message : "Failed to initialize session");
          setLoading(false);
        }
      });
    return () => {
      mounted = false;
    };
  }, []);

  const openLayerDrawer = useCallback(
    (layerNum: number) => {
      setActiveLayer(layerNum);
      setDrawerOpen(true);
    },
    []
  );

  const submitStage = useCallback(
    async (stage: number, answers: Record<string, string>) => {
      if (!session) throw new Error("Session not ready");
      const res = await submitStageAnswers(session, stage, answers);
      if (res.accepted) {
        setSession((prev) =>
          prev
            ? {
                ...prev,
                unlocked_stage: res.unlocked_stage,
                stage_token: res.stage_token,
                solved: Boolean(res.solved ?? prev.solved),
                flag: res.flag ?? prev.flag,
                layers: res.layers ?? prev.layers,
              }
            : prev
        );
      }
      return res;
    },
    [session]
  );

  const resetProgress = useCallback(async () => {
    if (!session) return;
    try {
      const updated = await resetWorkbenchSession(session);
      setSession(updated);
      setActiveLayer(1);
      setError(null);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      }
    }
  }, [session]);

  const toggleRenderMode = useCallback(() => {
    setRenderMode((prev) => (prev === "3d" ? "lite" : "3d"));
  }, []);

  return {
    session,
    loading,
    error,
    setError,
    activeLayer,
    setActiveLayer,
    drawerOpen,
    setDrawerOpen,
    openLayerDrawer,
    renderMode,
    toggleRenderMode,
    submitStage,
    resetProgress,
  };
}
