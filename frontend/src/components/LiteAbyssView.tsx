import React from "react";
import { LayerFlags } from "../api/client";

interface Props {
  layers: LayerFlags;
  onSelectRack: (layerNum: number) => void;
}

export const LiteAbyssView: React.FC<Props> = ({ layers, onSelectRack }) => {
  const nodes = [
    { layer: 1, depth: "0m", name: "Surface Ingestion Rack", unlocked: layers.layer1_surface },
    { layer: 2, depth: "-1400m", name: "Mid-Water Vault Rack", unlocked: layers.layer2_midwater },
    { layer: 3, depth: "-2600m", name: "Bathyal Policy Relay", unlocked: layers.layer3_bathyal },
    { layer: 4, depth: "-3800m", name: "Abyssal Cold Archive", unlocked: layers.layer4_abyssal },
  ];

  return (
    <div className="fixed inset-0 z-0 overflow-hidden bg-gradient-to-b from-[#06182c] via-[#040b16] to-[#02060d] pointer-events-none">
      {/* Subtle CSS light beams */}
      <div className="absolute -top-20 left-1/4 h-[120vh] w-48 -rotate-12 bg-gradient-to-b from-cyan-400/10 to-transparent blur-2xl" />
      <div className="absolute -top-20 right-1/4 h-[120vh] w-56 rotate-6 bg-gradient-to-b from-teal-400/10 to-transparent blur-2xl" />

      {/* Schematic depth grid */}
      <div className="absolute inset-0 opacity-15 bg-[radial-gradient(#22d3ee_1px,transparent_1px)] [background-size:28px_28px]" />

      {/* Floating decorative rack cards */}
      <div className="hidden lg:flex fixed right-16 top-28 flex-col gap-5 pointer-events-auto">
        {nodes.map((n) => (
          <button
            key={n.layer}
            disabled={!n.unlocked}
            onClick={() => onSelectRack(n.layer)}
            className={`w-56 rounded-lg border p-3 text-left transition ${
              n.unlocked
                ? "border-teal-500/50 bg-slate-900/70 hover:border-cyan-400 shadow-lg shadow-teal-950/50"
                : "border-slate-800 bg-slate-950/50 opacity-45 cursor-not-allowed"
            }`}
          >
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-cyan-300">{n.depth}</span>
              <span className={n.unlocked ? "text-teal-400" : "text-slate-500"}>
                {n.unlocked ? "SONAR ACTIVE" : "SEALED"}
              </span>
            </div>
            <div className="mt-1 text-sm font-semibold text-slate-100">{n.name}</div>
          </button>
        ))}
      </div>
    </div>
  );
};
