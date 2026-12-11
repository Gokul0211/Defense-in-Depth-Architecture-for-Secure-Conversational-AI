/**
 * The plan of the DIDA mark in its 200 x 200 viewBox (y down): five walls, one opening each, and the corridor route a
 * request takes to the core. The route follows corridor centre lines (8 units from each wall) and crosses every wall
 * at right angles through its real opening, so it never cuts a diagonal or passes through a wall.
 */
import { GAP, OPENINGS, OUTER_R, STEP, STROKE, WALLS } from "@/lib/three/labyrinth-geometry";

export type P = [number, number];
export const radius = (k: number) => OUTER_R - k * STEP; // 80 64 48 32 16
const HALF = 8; // corridor centre line offset from a wall
const per = (r: number) => r * (4 + Math.PI);

/** Point on D(r) at arc length s, centre coordinates, y up. Same walk as the mark's SVG path. */
function pointAt(r: number, s: number): P {
  const L = per(r); s = ((s % L) + L) % L;
  if (s <= r) return [-r, s];
  s -= r; if (s <= r) return [-r + s, r];
  s -= r; if (s <= Math.PI * r) { const a = Math.PI / 2 - s / r; return [r * Math.cos(a), r * Math.sin(a)]; }
  s -= Math.PI * r; if (s <= r) return [-s, -r];
  s -= r; return [-r, -r + s];
}

/** Arc length on D(r) of a point that lies on it (centre coordinates). */
function arcOf(r: number, [x, y]: P): number {
  const e = 1e-6;
  if (Math.abs(x + r) < e && y >= -e) return y;                         // left edge, upper half
  if (Math.abs(y - r) < e && x <= e) return r + (x + r);                // top edge
  if (x >= -e) return 2 * r + r * (Math.PI / 2 - Math.atan2(y, x));     // arc
  if (Math.abs(y + r) < e) return 2 * r + Math.PI * r - x;              // bottom edge
  return 3 * r + Math.PI * r + (y + r);                                 // left edge, lower half
}

/** Inward unit normal of D(r) at arc length s. */
function inward(r: number, s: number): P {
  const L = per(r); s = ((s % L) + L) % L;
  if (s < r || s > 3 * r + Math.PI * r) return [1, 0];
  if (s < 2 * r) return [0, -1];
  if (s <= 2 * r + Math.PI * r) { const [x, y] = pointAt(r, s); const l = Math.hypot(x, y); return [-x / l, -y / l]; }
  return [0, 1];
}

const toSvg = ([x, y]: P): P => [100 + x, 100 - y];
const add = (a: P, b: P, t: number): P => [a[0] + b[0] * t, a[1] + b[1] * t];

/** Walk D(r) from arc length a to b the shorter way round, sampling arcs densely. */
function walk(r: number, a: number, b: number): P[] {
  const L = per(r);
  let d = b - a; if (d > L / 2) d -= L; if (d < -L / 2) d += L;
  const n = Math.max(2, Math.ceil(Math.abs(d) / 1.5));
  return Array.from({ length: n + 1 }, (_, i) => pointAt(r, a + (d * i) / n));
}

export interface Route { d: string; points: P[]; length: number; crossings: number[] }

function finish(pts: P[], crossIdx: number[]): Route {
  const svg = pts.map(toSvg);
  const clean: P[] = []; const map: number[] = [];
  svg.forEach((p, i) => { const q = clean[clean.length - 1]; if (!q || Math.hypot(p[0] - q[0], p[1] - q[1]) > 1e-6) clean.push(p); map[i] = clean.length - 1; });
  const cum = [0];
  for (let i = 1; i < clean.length; i++) cum.push(cum[i - 1] + Math.hypot(clean[i][0] - clean[i - 1][0], clean[i][1] - clean[i - 1][1]));
  const length = cum[cum.length - 1];
  return {
    d: clean.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(2)},${p[1].toFixed(2)}`).join(" "),
    points: clean, length, crossings: crossIdx.map((i) => cum[map[i]] / length),
  };
}

/** Opening k: its centre on wall k (centre coordinates) and the inward normal there. */
export function opening(k: number): { at: P; n: P; s: number } {
  const r = radius(k), s = OPENINGS[k] * per(r);
  return { at: pointAt(r, s), n: inward(r, s), s };
}

/**
 * Route from outside the mark to wall `stopAt` (exclusive) or, with stopAt = WALLS, to the core centre.
 * `crossings[k]` is the fraction of the route's length at which it passes wall k.
 */
export function buildRoute(stopAt: number = WALLS): Route {
  const pts: P[] = []; const crossIdx: number[] = [];
  const o0 = opening(0);
  pts.push(add(o0.at, o0.n, -26));
  for (let k = 0; k < Math.min(stopAt, WALLS); k++) {
    const o = opening(k);
    crossIdx.push(pts.length); pts.push(o.at);
    pts.push(add(o.at, o.n, HALF));
    if (k + 1 < WALLS) {
      const rc = radius(k) - HALF;
      const nx = opening(k + 1);
      const from = arcOf(rc, add(o.at, o.n, HALF)), to = arcOf(rc, add(nx.at, nx.n, -HALF));
      pts.push(...walk(rc, from, to).slice(1));
    }
  }
  if (stopAt >= WALLS) pts.push([0, 0]);
  return finish(pts, crossIdx);
}

/** The opening of wall k as an SVG rect (for the stop bar). Openings on the arc are drawn as their chord's box. */
export function openingRect(k: number): { x: number; y: number; w: number; h: number } {
  const { at, n } = opening(k);
  const [cx, cy] = toSvg(at);
  const horizontalWall = Math.abs(n[1]) > 0.99; // top or bottom edge
  return horizontalWall
    ? { x: cx - GAP / 2, y: cy - STROKE / 2, w: GAP, h: STROKE }
    : { x: cx - STROKE / 2, y: cy - GAP / 2, w: STROKE, h: GAP };
}

/** Self-check: no route point lies inside a wall stroke away from that wall's opening. Returns the offending points. */
export function routeViolations(route: Route): P[] {
  const bad: P[] = [];
  for (const [X, Y] of route.points) {
    const p: P = [X - 100, 100 - Y];
    for (let k = 0; k < WALLS; k++) {
      const r = radius(k);
      // distance from p to D(r): nearest of the edges and the arc
      const dArc = p[0] >= 0 ? Math.abs(Math.hypot(p[0], p[1]) - r) : Infinity;
      const dTop = p[0] <= 0 && p[0] >= -r ? Math.abs(p[1] - r) : Infinity;
      const dBot = p[0] <= 0 && p[0] >= -r ? Math.abs(p[1] + r) : Infinity;
      const dLeft = Math.abs(p[1]) <= r ? Math.abs(p[0] + r) : Infinity;
      if (Math.min(dArc, dTop, dBot, dLeft) < STROKE / 2 - 0.25) {
        const o = opening(k).at;
        if (Math.hypot(p[0] - o[0], p[1] - o[1]) > GAP / 2) bad.push([X, Y]);
      }
    }
  }
  return bad;
}

/** Point at fraction f (0..1) of a route's length, by its own polyline (no DOM measurement). */
export function pointAtFraction(route: Route, f: number): P {
  const target = Math.max(0, Math.min(1, f)) * route.length;
  let acc = 0;
  for (let i = 1; i < route.points.length; i++) {
    const a = route.points[i - 1], b = route.points[i];
    const seg = Math.hypot(b[0] - a[0], b[1] - a[1]);
    if (acc + seg >= target) { const t = seg ? (target - acc) / seg : 0; return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t]; }
    acc += seg;
  }
  return route.points[route.points.length - 1];
}

/** Label position for wall k: just outside its opening. */
export function labelAt(k: number, offset = 13): P {
  const { at, n } = opening(k);
  return toSvg(add(at, n, -offset));
}

/** A short tick across the route where it passes wall k (SVG coordinates). */
export function tickAt(k: number, half = 6): [P, P] {
  const { at, n } = opening(k);
  const t: P = [-n[1], n[0]];
  return [toSvg(add(at, t, -half)), toSvg(add(at, t, half))];
}
