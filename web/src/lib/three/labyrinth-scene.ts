import * as THREE from "three";
import { Stage } from "./stage";
import { SCALE, WALLS, WALL_HEIGHT, OUTER_R, buildWallGeometry, particleRadii } from "./labyrinth-geometry";
import { SCENE_COLORS, type Theme } from "@/lib/theme";
import wallsVert from "@/shaders/walls.vert";
import wallsFrag from "@/shaders/walls.frag";
import particlesVert from "@/shaders/particles.vert";
import particlesFrag from "@/shaders/particles.frag";
import glowVert from "@/shaders/glow.vert";
import glowFrag from "@/shaders/glow.frag";

const SIGNAL = new THREE.Color("#ff4f1f");

/** Mutable state read each frame. GSAP writes to it; React never touches it. */
export interface LabyrinthState {
  rise: number[];          // 0..1 per wall
  highlight: number[];     // 0..1 per wall
  dim: number;             // 0..1 dims non-highlighted walls
  core: number;            // 0..1 core brightness
  pulse: number;           // 0..1 transient pulse
  flare: number;           // 0..1 global particle flare
  floor: number;           // 0..1 drafting grid and contact shadow
  pointer: { x: number; y: number };
  cam: { azimuth: number; elevation: number; distance: number; targetY: number };
  spin: number;            // slow idle rotation, radians
  probe: { x: number; z: number; amt: number }; // cursor probe on the floor plane
}

const initialState = (): LabyrinthState => ({
  rise: Array(WALLS).fill(0), highlight: Array(WALLS).fill(0), dim: 0, core: 0, pulse: 0, flare: 0, floor: 0,
  pointer: { x: 0, y: 0 },
  cam: { azimuth: 0.35, elevation: 0.62, distance: 18.4, targetY: 0.2 },
  spin: 0,
  probe: { x: 99, z: 99, amt: 0 },
});

export interface LabyrinthHandle {
  state: LabyrinthState;
  walls: THREE.Mesh[];
  setParticleActivity(n: number): void;
  setTheme(t: Theme): void;
}

// Drafting grid on the floor (world units), fading out from the centre, with a soft contact shadow under the walls.
const FLOOR_VERT = `varying vec2 vP; void main(){ vP = position.xy; gl_Position = projectionMatrix * modelViewMatrix * vec4(position,1.0); }`;
const FLOOR_FRAG = `precision highp float; varying vec2 vP; uniform vec3 uLine; uniform float uAmt; uniform float uShadow; uniform float uR;
float grid(vec2 p, float s){ vec2 g = abs(fract(p / s - 0.5) - 0.5) / fwidth(p / s); return 1.0 - min(min(g.x, g.y), 1.0); }
void main(){
  float r = length(vP) / uR;
  float fade = smoothstep(1.55, 0.35, r);
  float lines = max(grid(vP, 0.64) * 0.45, grid(vP, 3.2));
  float sh = smoothstep(1.12, 0.2, r) * uShadow;
  float a = (lines * 0.11 * fade + sh) * uAmt;
  gl_FragColor = vec4(mix(uLine, vec3(0.0), step(lines * 0.11 * fade, sh)), a);
}`;

export function buildLabyrinth(stage: Stage, opts: { particles: number; idleSpin?: boolean; parallaxDeg?: number; theme: Theme }): LabyrinthHandle {
  const state = initialState();
  const root = new THREE.Group();
  stage.scene.add(root);
  const col = (h: string) => new THREE.Color(h);

  const walls: THREE.Mesh[] = [];
  const edgeMat = stage.disposer.add(new THREE.LineBasicMaterial({ color: 0x141414, transparent: true, opacity: 0 }));
  const mats: THREE.ShaderMaterial[] = [];
  for (let k = 0; k < WALLS; k++) {
    const geo = stage.disposer.add(buildWallGeometry(k));
    const mat = stage.disposer.add(new THREE.ShaderMaterial({
      vertexShader: wallsVert, fragmentShader: wallsFrag,
      uniforms: {
        uHighlight: { value: 0 }, uDim: { value: 0 }, uHeight: { value: WALL_HEIGHT }, uSignal: { value: SIGNAL },
        uLo: { value: col("#000") }, uHi: { value: col("#fff") }, uEdge: { value: col("#fff") }, uEdgeMix: { value: 0.33 },
        uProbe: { value: new THREE.Vector3(99, 0, 99) }, uProbeAmt: { value: 0 }, uCore: { value: 0 }, uLightMode: { value: 0 },
      },
      side: THREE.DoubleSide,
    }));
    const mesh = new THREE.Mesh(geo, mat);
    mesh.scale.y = 0.0001;
    // ink edges: on the light theme the labyrinth is a white architect's model, drawn like the plan that follows it
    const edges = new THREE.LineSegments(stage.disposer.add(new THREE.EdgesGeometry(geo, 25)), edgeMat);
    mesh.add(edges);
    root.add(mesh); walls.push(mesh); mats.push(mat);
  }

  const floorR = OUTER_R * SCALE;
  const floorGeo = stage.disposer.add(new THREE.PlaneGeometry(floorR * 3.4, floorR * 3.4));
  const floorMat = stage.disposer.add(new THREE.ShaderMaterial({
    vertexShader: FLOOR_VERT, fragmentShader: FLOOR_FRAG, transparent: true, depthWrite: false,
    uniforms: { uLine: { value: col("#fff") }, uAmt: { value: 0 }, uShadow: { value: 0.3 }, uR: { value: floorR } },
  }));
  const floor = new THREE.Mesh(floorGeo, floorMat);
  floor.rotation.x = -Math.PI / 2;
  floor.position.y = -0.002;
  root.add(floor);

  // protected core
  const coreGeo = stage.disposer.add(new THREE.BoxGeometry(12 * SCALE, 12 * SCALE, 12 * SCALE));
  const core = new THREE.Mesh(coreGeo, stage.disposer.add(new THREE.MeshBasicMaterial({ color: SIGNAL })));
  core.position.y = 6 * SCALE;
  core.scale.setScalar(0.0001);
  root.add(core);

  // fake bloom: camera-facing sprite with a radial falloff
  const glowMat = stage.disposer.add(new THREE.ShaderMaterial({
    vertexShader: glowVert, fragmentShader: glowFrag, transparent: true, depthWrite: false, depthTest: false, blending: THREE.AdditiveBlending,
    uniforms: { uIntensity: { value: 0 }, uPulse: { value: 0 }, uLight: { value: 0 }, uSignal: { value: SIGNAL } },
  }));
  const glow = new THREE.Mesh(stage.disposer.add(new THREE.PlaneGeometry(3.2, 3.2)), glowMat);
  glow.position.y = 0.5;
glow.renderOrder = 2; // drawn over the walls: a bloom spills past what occludes it
  root.add(glow);

  // illustrative request particles: drift inward and stop at a wall; attack-tagged ones flare
  const count = opts.particles;
  const pGeo = stage.disposer.add(new THREE.BufferGeometry());
  const seed = new Float32Array(count), ang = new Float32Array(count), stop = new Float32Array(count), atk = new Float32Array(count);
  for (let i = 0; i < count; i++) {
    seed[i] = Math.random(); ang[i] = Math.random() * Math.PI * 2;
    const attack = Math.random() < 0.18;
    atk[i] = attack ? 1 : 0;
    stop[i] = attack ? Math.floor(Math.random() * 5) : Math.random() < 0.25 ? 5 : Math.floor(Math.random() * 5);
  }
  pGeo.setAttribute("position", new THREE.BufferAttribute(new Float32Array(count * 3), 3));
  pGeo.setAttribute("aSeed", new THREE.BufferAttribute(seed, 1));
  pGeo.setAttribute("aAngle", new THREE.BufferAttribute(ang, 1));
  pGeo.setAttribute("aStop", new THREE.BufferAttribute(stop, 1));
  pGeo.setAttribute("aAttack", new THREE.BufferAttribute(atk, 1));
  const pMat = stage.disposer.add(new THREE.ShaderMaterial({
    vertexShader: particlesVert, fragmentShader: particlesFrag, transparent: true, depthWrite: false,
    uniforms: {
      uTime: { value: 0 }, uSize: { value: 2.4 }, uPixelRatio: { value: stage.renderer.getPixelRatio() },
      uFlareGlobal: { value: 0 }, uRadii: { value: particleRadii() }, uBone: { value: col("#fff") }, uSignal: { value: SIGNAL }, uOpacity: { value: 1 },
      uProbe: { value: new THREE.Vector3(99, 0, 99) }, uProbeAmt: { value: 0 },
    },
  }));
  const points = new THREE.Points(pGeo, pMat);
  points.frustumCulled = false;
  root.add(points);

  const setTheme = (t: Theme) => {
    const c = SCENE_COLORS[t];
    const light = t === "light";
    for (const m of mats) {
      m.uniforms.uLo.value.set(c.lo); m.uniforms.uHi.value.set(c.hi); m.uniforms.uEdge.value.set(c.edge); m.uniforms.uEdgeMix.value = c.edgeMix;
      m.uniforms.uLightMode.value = light ? 1 : 0;
    }
    edgeMat.color.set(c.fg); edgeMat.opacity = light ? 0.7 : 0;
    pMat.uniforms.uOpacity.value = light ? 2.2 : 1;
    pMat.uniforms.uSize.value = light ? 3.4 : 2.4;
    glowMat.depthTest = !light; // light: the halo pools in the core's courtyard instead of washing over the walls
    floorMat.uniforms.uLine.value.set(c.line);
    floorMat.uniforms.uShadow.value = t === "light" ? 0.07 : 0.35;
    pMat.uniforms.uBone.value.set(c.dot);
    glowMat.uniforms.uLight.value = t === "light" ? 1 : 0;
    glowMat.blending = t === "light" ? THREE.NormalBlending : THREE.AdditiveBlending;
    glowMat.needsUpdate = true;
    stage.invalidate();
  };
  setTheme(opts.theme);

  let spinOn = opts.idleSpin ?? true;
  const parallax = ((opts.parallaxDeg ?? 3) * Math.PI) / 180;
  const target = new THREE.Vector3();

  stage.onFrame((dt, t) => {
    for (let k = 0; k < WALLS; k++) {
      walls[k].scale.y = Math.max(0.0001, state.rise[k]);
      mats[k].uniforms.uHighlight.value = state.highlight[k];
      mats[k].uniforms.uDim.value = state.dim * (1 - state.highlight[k]);
      mats[k].uniforms.uProbe.value.set(state.probe.x, 0, state.probe.z);
      mats[k].uniforms.uProbeAmt.value = state.probe.amt;
    }
    floorMat.uniforms.uAmt.value = state.floor;
    for (const m of mats) m.uniforms.uCore.value = state.core * (0.8 + 0.2 * (spinOn ? 0.5 + 0.5 * Math.sin(t * 1.05) : 0.5)) * (1 + state.pulse * 0.5);
    // the core breathes slowly once lit (about a 6 s cycle), so the still frame never looks frozen
    const breath = spinOn ? 0.5 + 0.5 * Math.sin(t * 1.05) : 0.5;
    core.scale.setScalar(Math.max(0.0001, state.core) * (1 + state.pulse * 0.25));
    glowMat.uniforms.uIntensity.value = state.core * (0.62 + 0.12 * breath);
    glowMat.uniforms.uPulse.value = state.pulse;
    glow.quaternion.copy(stage.camera.quaternion);
    pMat.uniforms.uTime.value = t;
    pMat.uniforms.uFlareGlobal.value = state.flare;
    pMat.uniforms.uProbe.value.set(state.probe.x, 0, state.probe.z);
    pMat.uniforms.uProbeAmt.value = state.probe.amt;
    pMat.uniforms.uPixelRatio.value = stage.renderer.getPixelRatio();
    if (spinOn) state.spin += dt * 0.05;
    const az = state.cam.azimuth + state.spin + state.pointer.x * parallax;
    const el = Math.min(1.45, state.cam.elevation + state.pointer.y * parallax * 0.6);
    const d = Math.max(state.cam.distance, 16 / stage.camera.aspect); // keep the outer wall in frame on narrow canvases
    stage.camera.position.set(Math.sin(az) * Math.cos(el) * d, Math.sin(el) * d, Math.cos(az) * Math.cos(el) * d);
    target.set(0, state.cam.targetY, 0);
    stage.camera.lookAt(target);
  });

  return {
    state, walls, setTheme,
    setParticleActivity: (n) => pGeo.setDrawRange(0, Math.max(0, Math.min(count, Math.floor(n)))),
  };
}
