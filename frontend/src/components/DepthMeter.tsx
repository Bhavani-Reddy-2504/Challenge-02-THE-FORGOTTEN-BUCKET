import React from "react";
import { Lock, Radio } from "lucide-react";
import { LayerFlags } from "../api/client";

interface Props {
  activeLayer: number;
  layers: LayerFlags;
  onDiveTo: (layerNum: number) => void;
}

const STRATA = [
  { id: 1, depth: "0m", label: "Surface", key: "layer1_surface" as const },
  { id: 2, depth: "-1400m", label: "Mid-Water Vault", key: "layer2_midwater" as const },
  { id: 3, depth: "-2600m", label: "Bathyal Relay", key: "layer3_bathyal" as const },
  { id: 4, depth: "-3800m", label: "Abyssal Archive", key: "layer4_abyssal" as const },
];

export const DepthMeter: React.FC<Props> = ({ activeLayer, layers, onDiveTo }) => {
  return (
    <aside className="fixed left-4 top-24 z-20 hidden md:flex flex-col gap-3 rounded-xl border border-teal-800/50 bg-[#040b16]/85 p-3 backdrop-blur-md">
      <div className="text-[10px] font-mono uppercase tracking-widest text-cyan-400/80">
        Bathymetry
      </div>
      {STRATA.map((s) => {
        const unlocked = layers[s.key];
        const isCurrent = activeLayer === s.id;
        return (
          <button
            key={s.id}
            onClick={() => onDiveTo(s.id)}
            className={`group flex items-center gap-3 rounded-lg px-2.5 py-2 text-left transition ${
              isCurrent
                ? "bg-teal-900/45 border border-cyan-400/50"
                : "border border-transparent hover:bg-slate-900/70"
            }`}
          >
            <div className="relative flex h-6 w-6 items-center justify-center">
              {unlocked ? (
                <>
                  <span className="absolute h-5 w-5 rounded-full bg-cyan-400/30 animate-sonar-ping" />
                  <Radio className="h-4 w-4 text-cyan-300" />
                </>
              ) : (
                <Lock className="h-3.5 w-3.5 text-slate-500" />
              )}
            </div>
            <div>
              <div className="font-mono text-xs text-cyan-300">{s.depth}</div>
              <div className="text-xs font-medium text-slate-200">{s.label}</div>
            </div>
          </button>
        );
      })}
    </aside>
  );
};
