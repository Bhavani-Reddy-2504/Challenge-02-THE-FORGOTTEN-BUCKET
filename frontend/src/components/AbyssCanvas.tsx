import React, { useEffect, useRef } from "react";
import * as THREE from "three";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { LayerFlags } from "../api/client";

gsap.registerPlugin(ScrollTrigger);

interface Props {
  layers: LayerFlags;
  activeLayer: number;
  onSelectRack: (layerNum: number) => void;
  onDepthChange: (layerNum: number) => void;
}

const LAYER_Y = [0, -18, -36, -54];

export const AbyssCanvas: React.FC<Props> = ({
  layers,
  onSelectRack,
  onDepthChange,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const layersRef = useRef(layers);
  layersRef.current = layers;

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const scene = new THREE.Scene();
    scene.background = new THREE.Color("#040b16");
    scene.fog = new THREE.FogExp2("#040b16", 0.026);

    const camera = new THREE.PerspectiveCamera(
      52,
      container.clientWidth / container.clientHeight,
      0.1,
      200
    );
    camera.position.set(0, 2, 20);

    const renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: "high-performance" });
    renderer.setSize(container.clientWidth, container.clientHeight);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    container.appendChild(renderer.domElement);

    // Lighting: abyssal ambient + bioluminescent teal/cyan volumetric accents
    const ambient = new THREE.AmbientLight("#0e3a53", 1.3);
    scene.add(ambient);

    const dirLight = new THREE.DirectionalLight("#22d3ee", 1.6);
    dirLight.position.set(8, 25, 12);
    scene.add(dirLight);

    const rimLight = new THREE.PointLight("#0d9488", 3.5, 65);
    rimLight.position.set(-10, -20, 10);
    scene.add(rimLight);

    // Volumetric cyan light shafts descending from surface
    const rayGeo = new THREE.ConeGeometry(4.5, 55, 24, 1, true);
    const rayMat = new THREE.MeshBasicMaterial({
      color: "#22d3ee",
      transparent: true,
      opacity: 0.045,
      side: THREE.DoubleSide,
      depthWrite: false,
    });
    [-7, 0, 7].forEach((x, idx) => {
      const shaft = new THREE.Mesh(rayGeo, rayMat);
      shaft.position.set(x, -12, -8 - idx * 2);
      shaft.rotation.z = (idx - 1) * 0.08;
      scene.add(shaft);
    });

    // Floating underwater particle bubbles
    const bubbleCount = 600;
    const bubblePositions = new Float32Array(bubbleCount * 3);
    for (let i = 0; i < bubbleCount; i++) {
      bubblePositions[i * 3] = (Math.random() - 0.5) * 44;
      bubblePositions[i * 3 + 1] = Math.random() * -75 + 10;
      bubblePositions[i * 3 + 2] = (Math.random() - 0.5) * 28;
    }
    const bubbleGeo = new THREE.BufferGeometry();
    bubbleGeo.setAttribute("position", new THREE.BufferAttribute(bubblePositions, 3));
    const bubbleMat = new THREE.PointsMaterial({
      color: "#22d3ee",
      size: 0.16,
      transparent: true,
      opacity: 0.45,
    });
    const bubbles = new THREE.Points(bubbleGeo, bubbleMat);
    scene.add(bubbles);

    // Submerged server racks across 4 depth strata
    const rackMeshes: THREE.Mesh[] = [];
    const sonarRings: { mesh: THREE.Mesh; layerNum: number }[] = [];

    const rackGeo = new THREE.BoxGeometry(3.2, 5.4, 2.2);
    const ringGeo = new THREE.RingGeometry(2.6, 2.85, 48);

    LAYER_Y.forEach((yPos, idx) => {
      const layerNum = idx + 1;
      const group = new THREE.Group();
      group.position.set(idx % 2 === 0 ? -3.4 : 3.4, yPos, 0);

      const rackMat = new THREE.MeshStandardMaterial({
        color: "#091b2e",
        emissive: "#0d9488",
        emissiveIntensity: 0.35,
        metalness: 0.65,
        roughness: 0.3,
      });
      const rack = new THREE.Mesh(rackGeo, rackMat);
      rack.userData = { layerNum };
      group.add(rack);
      rackMeshes.push(rack);

      // Bioluminescent rack status strips
      for (let b = -2; b <= 2; b++) {
        const stripGeo = new THREE.BoxGeometry(2.6, 0.12, 2.26);
        const stripMat = new THREE.MeshBasicMaterial({
          color: layerNum === 1 ? "#22d3ee" : "#0d9488",
        });
        const strip = new THREE.Mesh(stripGeo, stripMat);
        strip.position.y = b * 0.9;
        strip.userData = { layerNum };
        group.add(strip);
      }

      // Non-spoiler sonar pulse ring
      const ringMat = new THREE.MeshBasicMaterial({
        color: "#22d3ee",
        transparent: true,
        opacity: 0.45,
        side: THREE.DoubleSide,
      });
      const ring = new THREE.Mesh(ringGeo, ringMat);
      ring.rotation.x = Math.PI / 2;
      ring.position.y = -2.9;
      group.add(ring);
      sonarRings.push({ mesh: ring, layerNum });

      // Flanking structural seabed pillars
      const pillarGeo = new THREE.BoxGeometry(1.1, 8, 1.1);
      const pillarMat = new THREE.MeshStandardMaterial({
        color: "#061121",
        roughness: 0.85,
      });
      const pillar = new THREE.Mesh(pillarGeo, pillarMat);
      pillar.position.set(idx % 2 === 0 ? 7.5 : -7.5, -1, -4);
      group.add(pillar);

      scene.add(group);
    });

    // GSAP ScrollTrigger camera dive
    const scrollObj = { camY: 2 };
    const st = gsap.to(scrollObj, {
      camY: -54,
      ease: "none",
      scrollTrigger: {
        trigger: "#abyss-scroll-track",
        start: "top top",
        end: "bottom bottom",
        scrub: 0.8,
        onUpdate: (self) => {
          const p = self.progress;
          const layerIdx = p < 0.25 ? 1 : p < 0.52 ? 2 : p < 0.78 ? 3 : 4;
          onDepthChange(layerIdx);
        },
      },
    });

    // Raycaster for clicking submerged server racks
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    const onPointerClick = (ev: MouseEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(rackMeshes, false);
      if (hits.length > 0) {
        const layerNum = hits[0].object.userData.layerNum as number;
        const unlockedMap: Record<number, boolean> = {
          1: layersRef.current.layer1_surface,
          2: layersRef.current.layer2_midwater,
          3: layersRef.current.layer3_bathyal,
          4: layersRef.current.layer4_abyssal,
        };
        if (unlockedMap[layerNum]) {
          onSelectRack(layerNum);
        }
      }
    };
    renderer.domElement.addEventListener("click", onPointerClick);

    const onResize = () => {
      if (!container) return;
      camera.aspect = container.clientWidth / container.clientHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(container.clientWidth, container.clientHeight);
    };
    window.addEventListener("resize", onResize);

    let rafId = 0;
    const clock = new THREE.Clock();
    const animate = () => {
      rafId = requestAnimationFrame(animate);
      const elapsed = clock.getElapsedTime();

      camera.position.y += (scrollObj.camY - camera.position.y) * 0.1;
      camera.position.x = Math.sin(elapsed * 0.35) * 0.35;
      camera.lookAt(0, camera.position.y - 1.5, 0);

      // Float bubbles upward gently
      const posAttr = bubbleGeo.getAttribute("position") as THREE.BufferAttribute;
      for (let i = 0; i < bubbleCount; i++) {
        let y = posAttr.getY(i) + 0.025;
        if (y > 12) y = -68;
        posAttr.setY(i, y);
      }
      posAttr.needsUpdate = true;

      // Update unlocked sonar pings & rack glow
      const unlockedMap: Record<number, boolean> = {
        1: layersRef.current.layer1_surface,
        2: layersRef.current.layer2_midwater,
        3: layersRef.current.layer3_bathyal,
        4: layersRef.current.layer4_abyssal,
      };
      sonarRings.forEach(({ mesh, layerNum }) => {
        const unlocked = unlockedMap[layerNum];
        const mat = mesh.material as THREE.MeshBasicMaterial;
        if (unlocked) {
          const pulse = (elapsed * 0.8 + layerNum * 0.3) % 1;
          mesh.scale.setScalar(0.85 + pulse * 0.8);
          mat.opacity = (1 - pulse) * 0.55;
        } else {
          mesh.scale.setScalar(0.75);
          mat.opacity = 0.08;
        }
      });

      rackMeshes.forEach((rack) => {
        const lnum = rack.userData.layerNum as number;
        const unlocked = unlockedMap[lnum];
        const mat = rack.material as THREE.MeshStandardMaterial;
        mat.emissiveIntensity = unlocked ? 0.55 + Math.sin(elapsed * 2 + lnum) * 0.15 : 0.08;
        rack.rotation.y = Math.sin(elapsed * 0.25 + lnum) * 0.12;
      });

      renderer.render(scene, camera);
    };
    animate();

    return () => {
      cancelAnimationFrame(rafId);
      st.scrollTrigger?.kill();
      st.kill();
      window.removeEventListener("resize", onResize);
      renderer.domElement.removeEventListener("click", onPointerClick);
      renderer.dispose();
      if (container.contains(renderer.domElement)) {
        container.removeChild(renderer.domElement);
      }
    };
  }, [onDepthChange, onSelectRack]);

  return <div ref={containerRef} className="fixed inset-0 z-0 cursor-pointer" />;
};
