import * as THREE from "three";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { currentTheme, onTheme, type Theme } from "@/lib/theme";

/**
 * The chat's paths as a card model: layers are walls with one opening, the model is a block, documents and tools sit
 * on their own lanes. White card on light, dark card with bone edges on dark. The scene is dumb: the caller sets how
 * present each piece is (emph), which one is painted (hot) and where the packet is. The packet is a small lit signal
 * (its own light, a glow and a short trail); dots drift along the lanes while the stage is on screen. Shadows render
 * only when the pieces change; under reduced motion only changed frames render.
 */

export type NodeId = "you" | "L1" | "L2" | "L3" | "model" | "L5" | "answer" | "file" | "ingest" | "kb" | "L4" | "tools" | "scan";
export type LabelAt = "above" | "below" | "left" | "right";
type Kind = "wallX" | "wallZ" | "plate" | "block" | "low" | "stack";

// wallX: the path runs along x, so the wall spans z; wallZ the other way.
export const NODES: Record<NodeId, { x: number; z: number; kind: Kind; label: string; at?: LabelAt }> = {
  you: { x: -7.5, z: 0, kind: "plate", label: "You" },
  L1: { x: -5, z: 0, kind: "wallX", label: "L1 Input" },
  L2: { x: -2.5, z: 0, kind: "wallX", label: "L2 Documents" },
  L3: { x: 0, z: 0, kind: "wallX", label: "L3 Conversation" },
  model: { x: 2.5, z: 0, kind: "block", label: "Model" },
  L5: { x: 5, z: 0, kind: "wallX", label: "L5 Output" },
  answer: { x: 7.5, z: 0, kind: "plate", label: "Answer" },
  file: { x: -7.5, z: -3, kind: "plate", label: "Your file" },
  ingest: { x: -5, z: -3, kind: "wallX", label: "L2 at upload" },
  kb: { x: -2.5, z: -3, kind: "stack", label: "Knowledge base" },
  L4: { x: 2.5, z: 2, kind: "wallZ", label: "L4 Tool calls", at: "left" },
  tools: { x: 2.5, z: 4, kind: "low", label: "Tools", at: "below" },
  scan: { x: 4.4, z: 2.2, kind: "wallZ", label: "L1 + L2 on the result", at: "right" },
};
export const NODE_IDS = Object.keys(NODES) as NodeId[];

const WALL = { h: 0.9, t: 0.16, len: 1.6, gap: 0.5 };
const HEIGHT: Record<Kind, number> = { wallX: WALL.h, wallZ: WALL.h, plate: 0.06, block: 0.75, low: 0.45, stack: 0.42 };
const HOT = 0xff4f1f;
const LOOK: Record<Theme, { card: number; plinth: number; ink: number; env: number; hemi: [number, number, number]; emissive: number; light: number; edgeMin: number }> = {
  light: { card: 0xf3f3f0, plinth: 0xfbfbf9, ink: 0x141414, env: 0.45, hemi: [0xffffff, 0xd9d9d3, 0.3], emissive: 0.12, light: 2.5, edgeMin: 0.08 },
  dark: { card: 0x34343a, plinth: 0x161618, ink: 0xefebe3, env: 0.3, hemi: [0xb5b1a8, 0x050506, 0.45], emissive: 0.55, light: 7, edgeMin: 0.22 },
};
export const PACKET_Y = 0.3;

export interface ChatSceneState {
  emph: Record<NodeId, number>; // 0..1 presence (faded when 0)
  hot: Record<NodeId, number>;  // 0..1 painted
  packet: { x: number; z: number } | null;
}

export interface ChatScene {
  state: ChatSceneState;
  set(p: Partial<ChatSceneState>): void;
  anchors(): { id: NodeId; x: number; y: number; at: LabelAt }[];
  ready: Promise<void>;
  dispose(): void;
}

function boxesFor(kind: Kind): { size: [number, number, number]; at: [number, number, number] }[] {
  const side = (WALL.len - WALL.gap) / 2, off = WALL.gap / 2 + side / 2;
  switch (kind) {
    case "wallX": return [-1, 1].map((s) => ({ size: [WALL.t, WALL.h, side], at: [0, WALL.h / 2, s * off] }));
    case "wallZ": return [-1, 1].map((s) => ({ size: [side, WALL.h, WALL.t], at: [s * off, WALL.h / 2, 0] }));
    case "plate": return [{ size: [0.9, 0.06, 0.9], at: [0, 0.03, 0] }];
    case "block": return [{ size: [1.3, 0.75, 1.3], at: [0, 0.375, 0] }];
    case "low": return [{ size: [1.4, 0.45, 0.9], at: [0, 0.225, 0] }];
    case "stack": return [0, 1, 2].map((i) => ({ size: [1.1, 0.07, 0.8], at: [0, 0.035 + i * 0.17, 0] }));
  }
}

export function createChatScene(canvas: HTMLCanvasElement, container: HTMLElement, opts: { onLost?: () => void } = {}): ChatScene {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
  renderer.setClearColor(0x000000, 0);
  renderer.toneMapping = THREE.NeutralToneMapping;
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFShadowMap;

  const scene = new THREE.Scene();
  const pmrem = new THREE.PMREMGenerator(renderer);
  const room = new RoomEnvironment();
  const envTex = pmrem.fromScene(room, 0.04).texture;
  scene.environment = envTex;
  scene.environmentIntensity = 0.45;

  const sun = new THREE.DirectionalLight(0xffffff, 2.2);
  sun.position.set(-6, 10, 5);
  sun.castShadow = true;
  sun.shadow.mapSize.set(2048, 2048);
  Object.assign(sun.shadow.camera, { left: -11, right: 11, top: 11, bottom: -11, near: 1, far: 40 });
  sun.shadow.bias = -0.0004;
  sun.shadow.normalBias = 0.02;
  renderer.shadowMap.autoUpdate = false; // the shadow map is redrawn only when pieces change (apply)
  const hemi = new THREE.HemisphereLight(0xffffff, 0xd9d9d3, 0.3);
  scene.add(sun, hemi);

  const disposables: { dispose(): void }[] = [envTex, pmrem];
  const plinthMat = new THREE.MeshStandardMaterial({ color: 0xfbfbf9, roughness: 0.95 });
  const plinth = new THREE.Mesh(new THREE.BoxGeometry(17.4, 0.2, 9.6), plinthMat);
  plinth.position.set(0, -0.1, 0.5);
  plinth.receiveShadow = true;
  const plinthEdges = new THREE.LineBasicMaterial({ color: 0x141414, transparent: true, opacity: 0.25 });
  plinth.add(new THREE.LineSegments(new THREE.EdgesGeometry(plinth.geometry), plinthEdges));
  scene.add(plinth);
  disposables.push(plinthMat, plinthEdges);

  // lanes drawn on the plinth, so the routes read before anything moves
  const laneMat = new THREE.LineDashedMaterial({ color: 0x141414, transparent: true, opacity: 0.35, dashSize: 0.18, gapSize: 0.12 });
  const LANES: [number, number][][] = [];
  const lane = (pts: [number, number][]) => {
    LANES.push(pts);
    const l = new THREE.Line(new THREE.BufferGeometry().setFromPoints(pts.map(([x, z]) => new THREE.Vector3(x, 0.005, z))), laneMat);
    l.computeLineDistances();
    scene.add(l);
  };
  lane([[-7.5, 0], [7.5, 0]]);
  lane([[-7.5, -3], [-2.5, -3], [-3.7, -3], [-3.7, 0]]);
  lane([[2.5, 0], [2.5, 4], [4.4, 4], [4.4, 1], [2.5, 0]]);
  disposables.push(laneMat);
  // drafting grid on the plinth top (1 unit), the same paper the hero's labyrinth stands on
  const gridMat = new THREE.LineBasicMaterial({ color: 0x141414, transparent: true, opacity: 0.07 });
  const gridPts: THREE.Vector3[] = [];
  for (let x = -8; x <= 8; x++) gridPts.push(new THREE.Vector3(x, 0.002, -4.2), new THREE.Vector3(x, 0.002, 5.2));
  for (let z = -4; z <= 5; z++) gridPts.push(new THREE.Vector3(-8.6, 0.002, z), new THREE.Vector3(8.6, 0.002, z));
  scene.add(new THREE.LineSegments(new THREE.BufferGeometry().setFromPoints(gridPts), gridMat));
  disposables.push(gridMat);

  const parts = {} as Record<NodeId, { mat: THREE.MeshStandardMaterial; edge: THREE.LineBasicMaterial }>;
  for (const id of NODE_IDS) {
    const n = NODES[id];
    const mat = new THREE.MeshStandardMaterial({ color: 0xf3f3f0, roughness: 0.92, transparent: true, emissive: HOT, emissiveIntensity: 0 });
    const edge = new THREE.LineBasicMaterial({ color: 0x141414, transparent: true, opacity: 0.45 });
    const g = new THREE.Group();
    g.position.set(n.x, 0, n.z);
    for (const b of boxesFor(n.kind)) {
      const m = new THREE.Mesh(new THREE.BoxGeometry(...b.size), mat);
      m.position.set(...b.at);
      m.castShadow = true; m.receiveShadow = true;
      m.add(new THREE.LineSegments(new THREE.EdgesGeometry(m.geometry), edge));
      g.add(m);
    }
    scene.add(g);
    parts[id] = { mat, edge };
    disposables.push(mat, edge);
  }

  const packetMat = new THREE.MeshStandardMaterial({ color: HOT, roughness: 0.6, emissive: HOT, emissiveIntensity: 0.6 });
  const packet = new THREE.Mesh(new THREE.BoxGeometry(0.26, 0.26, 0.26), packetMat);
  packet.visible = false;
  // the packet lights what it passes: a short-range point light and a soft glow sprite
  const pLight = new THREE.PointLight(HOT, 2.5, 3.2, 1.6);
  pLight.position.y = 0.35;
  packet.add(pLight);
  const glowTex = (() => {
    const c = document.createElement("canvas"); c.width = c.height = 64;
    const g = c.getContext("2d")!, r = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    r.addColorStop(0, "rgba(255,79,31,0.9)"); r.addColorStop(0.35, "rgba(255,79,31,0.35)"); r.addColorStop(1, "rgba(255,79,31,0)");
    g.fillStyle = r; g.fillRect(0, 0, 64, 64);
    return new THREE.CanvasTexture(c);
  })();
  const glowMat = new THREE.SpriteMaterial({ map: glowTex, transparent: true, depthWrite: false, blending: THREE.AdditiveBlending });
  const glow = new THREE.Sprite(glowMat);
  glow.scale.setScalar(1.5);
  packet.add(glow);
  scene.add(packet);
  // trail: the last positions of the packet, drawn as a fading line
  const TRAIL = 28;
  const trailPos = new Float32Array(TRAIL * 3), trailCol = new Float32Array(TRAIL * 4);
  const trailGeo = new THREE.BufferGeometry();
  trailGeo.setAttribute("position", new THREE.BufferAttribute(trailPos, 3));
  trailGeo.setAttribute("color", new THREE.BufferAttribute(trailCol, 4));
  const trailMat = new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, depthWrite: false });
  const trail = new THREE.Line(trailGeo, trailMat);
  trail.frustumCulled = false;
  scene.add(trail);
  let trailN = 0;
  // ambient flow: dots drifting along every lane, so the routes read as live paths
  const FLOW_PER = 9;
  const flowPts = LANES.flatMap((pts) => { let len = 0; const seg = pts.slice(1).map((q, i) => { const l = Math.hypot(q[0] - pts[i][0], q[1] - pts[i][1]); len += l; return l; }); return Array.from({ length: FLOW_PER }, (_, k) => ({ pts, seg, len, u: k / FLOW_PER })); });
  const flowPos = new Float32Array(flowPts.length * 3);
  const flowGeo = new THREE.BufferGeometry();
  flowGeo.setAttribute("position", new THREE.BufferAttribute(flowPos, 3));
  const flowMat = new THREE.PointsMaterial({ color: 0x141414, size: 3, sizeAttenuation: false, transparent: true, opacity: 0.45, depthWrite: false });
  const flow = new THREE.Points(flowGeo, flowMat);
  flow.frustumCulled = false;
  scene.add(flow);
  const placeFlow = (dt: number) => {
    flowPts.forEach((f, i) => {
      f.u = (f.u + dt * 0.55 / f.len) % 1;
      let d = f.u * f.len, j = 0;
      while (j < f.seg.length - 1 && d > f.seg[j]) { d -= f.seg[j]; j++; }
      const a = f.pts[j], b = f.pts[j + 1], k = f.seg[j] ? d / f.seg[j] : 0;
      flowPos.set([a[0] + (b[0] - a[0]) * k, 0.03, a[1] + (b[1] - a[1]) * k], i * 3);
    });
    flowGeo.attributes.position.needsUpdate = true;
  };
  placeFlow(0);
  disposables.push(packetMat, glowTex, glowMat, trailGeo, trailMat, flowGeo, flowMat);

  let look = LOOK.light;
  const paint = (t: Theme) => {
    look = LOOK[t];
    plinthMat.color.set(look.plinth);
    plinthEdges.color.set(look.ink); laneMat.color.set(look.ink); gridMat.color.set(look.ink); gridMat.opacity = t === "dark" ? 0.09 : 0.07; flowMat.color.set(look.ink);
    for (const id of NODE_IDS) parts[id].edge.color.set(look.ink);
    scene.environmentIntensity = look.env;
    hemi.color.set(look.hemi[0]); hemi.groundColor.set(look.hemi[1]); hemi.intensity = look.hemi[2];
    pLight.intensity = look.light;
    glowMat.blending = t === "dark" ? THREE.AdditiveBlending : THREE.NormalBlending;
    glowMat.opacity = t === "dark" ? 1 : 0.55;
    glowMat.needsUpdate = true;
    white.set(look.card);
    apply();
  };

  const cam = new THREE.OrthographicCamera(-1, 1, 1, -1, 0.1, 100);
  const target = new THREE.Vector3(0, 0.3, 0.5);
  const az = THREE.MathUtils.degToRad(-30), el = THREE.MathUtils.degToRad(62); // high enough that the plan fills a square stage
  cam.position.set(target.x + Math.sin(az) * Math.cos(el) * 40, target.y + Math.sin(el) * 40, target.z + Math.cos(az) * Math.cos(el) * 40);
  cam.lookAt(target);
  cam.updateMatrixWorld();

  const tmp = new THREE.Vector3(), white = new THREE.Color(0xf3f3f0), hot = new THREE.Color(HOT);
  let w = 1, h = 1;

  function fit() {
    // fit the plinth's projected corners (camera space) to the container, keeping the aspect ratio
    const xs: number[] = [], ys: number[] = [];
    for (const x of [-8.7, 8.7]) for (const y of [-0.2, 1]) for (const z of [-4.3, 5.3]) {
      tmp.set(x, y, z).applyMatrix4(cam.matrixWorldInverse); xs.push(tmp.x); ys.push(tmp.y);
    }
    const cx = (Math.min(...xs) + Math.max(...xs)) / 2, cy = (Math.min(...ys) + Math.max(...ys)) / 2;
    let hw = (Math.max(...xs) - Math.min(...xs)) / 2 * 1.04, hh = (Math.max(...ys) - Math.min(...ys)) / 2 * 1.14;
    if (hw / hh > w / h) hh = hw * h / w; else hw = hh * w / h;
    Object.assign(cam, { left: cx - hw, right: cx + hw, top: cy + hh, bottom: cy - hh });
    cam.updateProjectionMatrix();
  }

  const state: ChatSceneState = {
    emph: Object.fromEntries(NODE_IDS.map((id) => [id, 1])) as Record<NodeId, number>,
    hot: Object.fromEntries(NODE_IDS.map((id) => [id, 0])) as Record<NodeId, number>,
    packet: null,
  };

  let frame = 0, disposed = false, live = false, last = 0;
  const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const render = (now: number) => {
    frame = 0;
    if (disposed) return;
    const dt = last ? Math.min(0.1, (now - last) / 1000) : 0;
    last = now;
    if (live) placeFlow(dt);
    renderer.render(scene, cam);
    if (live) frame = requestAnimationFrame(render);
  };
  const invalidate = () => { if (!frame && !disposed) frame = requestAnimationFrame(render); };
  const io = new IntersectionObserver(([e]) => {
    live = e.isIntersecting && !still && !document.hidden;
    last = 0;
    if (live) invalidate();
  });
  io.observe(container);

  function apply() {
    for (const id of NODE_IDS) {
      const e = state.emph[id], p = parts[id];
      p.mat.color.lerpColors(white, hot, state.hot[id]);
      p.mat.emissiveIntensity = state.hot[id] * look.emissive;
      p.mat.opacity = 0.18 + 0.82 * e;
      p.mat.depthWrite = e > 0.5;
      p.edge.opacity = look.edgeMin + (0.5 - look.edgeMin) * e;
    }
    packet.visible = !!state.packet;
    if (state.packet) {
      const moved = packet.position.x !== state.packet.x || packet.position.z !== state.packet.z;
      packet.position.set(state.packet.x, PACKET_Y, state.packet.z);
      if (moved || !trailN) { trailPos.copyWithin(3, 0, (TRAIL - 1) * 3); trailPos.set([state.packet.x, PACKET_Y, state.packet.z], 0); trailN = Math.min(TRAIL, trailN + 1); }
    } else trailN = 0;
    for (let i = 0; i < TRAIL; i++) trailCol.set([1, 0.31, 0.12, i < trailN ? (1 - i / TRAIL) * 0.7 : 0], i * 4);
    trailGeo.setDrawRange(0, Math.max(0, trailN));
    trailGeo.attributes.position.needsUpdate = true; trailGeo.attributes.color.needsUpdate = true;
    renderer.shadowMap.needsUpdate = true;
    invalidate();
  }

  function resize() {
    w = Math.max(1, container.clientWidth); h = Math.max(1, container.clientHeight);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
    renderer.setSize(w, h, false);
    fit();
    invalidate();
  }

  const ro = new ResizeObserver(resize);
  ro.observe(container);
  const onLost = (e: Event) => { e.preventDefault(); opts.onLost?.(); };
  canvas.addEventListener("webglcontextlost", onLost);
  resize();
  paint(currentTheme());
  const offTheme = onTheme(paint);
  const ready = renderer.compileAsync(scene, cam).then(() => undefined, () => undefined);

  return {
    state,
    set(p) { Object.assign(state, p); apply(); },
    anchors() {
      return NODE_IDS.map((id) => {
        const n = NODES[id];
        // the tool lane is short on screen, so its labels sit beside or below their piece instead of above
        const at = n.at ?? "above", top = HEIGHT[n.kind];
        const v = tmp.set(n.x, at === "above" ? top + 0.2 : at === "below" ? 0 : top / 2, n.z + (at === "below" ? 0.45 : 0)).project(cam);
        return { id, x: ((v.x + 1) / 2) * w, y: ((1 - v.y) / 2) * h, at };
      });
    },
    ready,
    dispose() {
      disposed = true;
      cancelAnimationFrame(frame);
      ro.disconnect();
      io.disconnect();
      offTheme();
      canvas.removeEventListener("webglcontextlost", onLost);
      scene.traverse((o) => { (o as THREE.Mesh).geometry?.dispose?.(); });
      disposables.forEach((d) => d.dispose());
      room.dispose?.();
      renderer.dispose();
      renderer.forceContextLoss();
    },
  };
}
