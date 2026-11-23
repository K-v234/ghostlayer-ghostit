import type { GEdge, GNode } from "../../lib/types";

export interface Placed { node: GNode; x: number; y: number; r: number }
export interface Layout { placed: Map<string, Placed>; edges: GEdge[]; width: number; height: number }

const COL = 150, ROW = 110, LEAF_DX = 26, LEAF_DY = 40;

/** Deterministic layered layout: the process tree runs top to bottom (ancestors above, children below); each process's network
 *  peers and files fan out beneath it. Pure function, so it is unit-tested and the canvas only draws. */
export function layoutGraph(nodes: GNode[], edges: GEdge[]): Layout {
  const procs = nodes.filter((n) => n.kind === "process");
  const spawn = edges.filter((e) => e.kind === "spawn");
  const parentOf = new Map(spawn.map((e) => [e.target, e.source]));
  const kids = new Map<string, string[]>();
  for (const e of spawn) kids.set(e.source, [...(kids.get(e.source) ?? []), e.target]);
  const depth = new Map<string, number>();
  const roots = procs.filter((p) => !parentOf.has(p.id)).map((p) => p.id).sort();
  const q = [...roots]; roots.forEach((r) => depth.set(r, 0));
  while (q.length) { const id = q.shift()!; for (const c of (kids.get(id) ?? []).sort()) if (!depth.has(c)) { depth.set(c, depth.get(id)! + 1); q.push(c); } }
  procs.forEach((p) => { if (!depth.has(p.id)) depth.set(p.id, 0); });               // cycles or orphans: put them on the top row

  const leavesOf = new Map<string, GNode[]>();
  const byId = new Map(nodes.map((n) => [n.id, n]));
  for (const e of edges.filter((e) => e.kind !== "spawn")) {
    const leaf = byId.get(e.target); if (!leaf || leaf.kind === "process") continue;
    leavesOf.set(e.source, [...(leavesOf.get(e.source) ?? []), leaf]);
  }
  const rows = new Map<number, string[]>();
  for (const p of procs) rows.set(depth.get(p.id)!, [...(rows.get(depth.get(p.id)!) ?? []), p.id]);
  const placed = new Map<string, Placed>();
  let maxY = 0, maxX = 0;
  for (const [d, ids] of [...rows.entries()].sort((a, b) => a[0] - b[0])) {      // one column per generation, ancestors on the left
    let y = 50; const x = 70 + d * COL;
    ids.sort().forEach((id) => {
      const n = byId.get(id)!;
      placed.set(id, { node: n, x, y, r: n.focus ? 16 : 12 });
      const mine = [...(leavesOf.get(id) ?? [])].sort((p, q) => (p.kind + p.id).localeCompare(q.kind + q.id));
      mine.forEach((leaf, k) => {
        if (placed.has(leaf.id)) return;
        const lx = x + LEAF_DX + (k % 2) * 10, ly = y + LEAF_DY + k * 22;
        placed.set(leaf.id, { node: leaf, x: lx, y: ly, r: 7 }); maxY = Math.max(maxY, ly); maxX = Math.max(maxX, lx);
      });
      maxY = Math.max(maxY, y); maxX = Math.max(maxX, x);
      y += mine.length ? LEAF_DY + mine.length * 22 + 36 : ROW * 0.6;               // the next process in this column starts below this one's leaves
    });
  }
  return { placed, edges: edges.filter((e) => placed.has(e.source) && placed.has(e.target)), width: maxX + 200, height: maxY + 60 };
}

export function distToSegment(px: number, py: number, ax: number, ay: number, bx: number, by: number): number {
  const dx = bx - ax, dy = by - ay; const l2 = dx * dx + dy * dy;
  const t = l2 === 0 ? 0 : Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / l2));
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}

export type Hit = { type: "node"; id: string } | { type: "edge"; id: string } | null;
/** World-space hit test: nodes win over edges; the tolerance is in world units so it scales with zoom. */
export function hitTest(l: Layout, x: number, y: number, tol = 6): Hit {
  let best: Hit = null, bestD = Infinity;
  for (const p of l.placed.values()) { const d = Math.hypot(x - p.x, y - p.y); if (d <= p.r + tol && d < bestD) { best = { type: "node", id: p.node.id }; bestD = d; } }
  if (best) return best;
  for (const e of l.edges) {
    const a = l.placed.get(e.source)!, b = l.placed.get(e.target)!;
    const d = distToSegment(x, y, a.x, a.y, b.x, b.y);
    if (d <= tol && d < bestD) { best = { type: "edge", id: e.id }; bestD = d; }
  }
  return best;
}
