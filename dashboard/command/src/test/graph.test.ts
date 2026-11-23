import { describe, expect, it } from "vitest";
import { distToSegment, hitTest, layoutGraph } from "../features/investigation/layout";
import type { GEdge, GNode } from "../lib/types";

const P = (pid: number, extra: Partial<GNode> = {}): GNode => ({ id: `p:${pid}`, kind: "process", label: `proc${pid}`, pid, events: 1, ...extra });
const leaf = (id: string, kind: "network" | "file"): GNode => ({ id, kind, label: id, events: 1 });
const E = (s: string, t: string, kind: GEdge["kind"] = "spawn"): GEdge => ({ id: `${s}>${t}`, source: s, target: t, kind, observed: true, count: 1, evidence_event_id: 1 });

const nodes = [P(1), P(100), P(200), P(300, { focus: true }), P(400), P(301), leaf("n:1.2.3.4:443", "network"), leaf("f:/tmp/x", "file")];
const edges = [E("p:1", "p:100"), E("p:100", "p:200"), E("p:200", "p:300"), E("p:300", "p:400"), E("p:200", "p:301"), E("p:300", "n:1.2.3.4:443", "connect"), E("p:300", "f:/tmp/x", "file")];

describe("graph layout", () => {
  const l = layoutGraph(nodes, edges);
  it("puts ancestors left of descendants, one column per generation", () => {
    const x = (id: string) => l.placed.get(id)!.x;
    expect(x("p:1")).toBeLessThan(x("p:100")); expect(x("p:100")).toBeLessThan(x("p:200")); expect(x("p:200")).toBeLessThan(x("p:300"));
    expect(x("p:300")).toBe(x("p:301")); expect(x("p:300")).toBeLessThan(x("p:400"));
  });
  it("hangs network peers and files under their process and places every node", () => {
    expect(l.placed.size).toBe(nodes.length);
    expect(l.placed.get("n:1.2.3.4:443")!.y).toBeGreaterThan(l.placed.get("p:300")!.y);
    expect(l.placed.get("f:/tmp/x")!.y).toBeGreaterThan(l.placed.get("p:300")!.y);
    expect(l.placed.get("f:/tmp/x")!.y).not.toBe(l.placed.get("n:1.2.3.4:443")!.y);
  });
  it("never stacks two nodes on the same spot", () => {
    const ps = [...l.placed.values()];
    for (let i = 0; i < ps.length; i++) for (let j = i + 1; j < ps.length; j++) expect(Math.hypot(ps[i].x - ps[j].x, ps[i].y - ps[j].y)).toBeGreaterThan(10);
  });
  it("is deterministic regardless of input order", () => {
    const l2 = layoutGraph([...nodes].reverse(), [...edges].reverse());
    for (const [id, p] of l.placed) { expect(l2.placed.get(id)!.x).toBe(p.x); expect(l2.placed.get(id)!.y).toBe(p.y); }
  });
  it("survives a parent cycle and an empty graph", () => {
    const c = layoutGraph([P(7), P(8)], [E("p:7", "p:8"), E("p:8", "p:7")]);
    expect(c.placed.size).toBe(2);
    expect(layoutGraph([], []).placed.size).toBe(0);
  });
  it("drops edges whose endpoint is not placed", () => {
    expect(layoutGraph([P(1)], [E("p:1", "p:2")]).edges).toHaveLength(0);
  });
});

describe("hit testing", () => {
  const l = layoutGraph(nodes, edges);
  it("finds a node under the pointer, and prefers it over an edge", () => {
    const p = l.placed.get("p:200")!;
    expect(hitTest(l, p.x + 2, p.y - 2)).toEqual({ type: "node", id: "p:200" });
  });
  it("finds an edge between two nodes and nothing in empty space", () => {
    const a = l.placed.get("p:1")!, b = l.placed.get("p:100")!;
    expect(hitTest(l, (a.x + b.x) / 2, (a.y + b.y) / 2)).toEqual({ type: "edge", id: "p:1>p:100" });
    expect(hitTest(l, -500, -500)).toBeNull();
  });
  it("measures distance to a segment, including past its ends", () => {
    expect(distToSegment(5, 3, 0, 0, 10, 0)).toBe(3);
    expect(distToSegment(13, 4, 0, 0, 10, 0)).toBe(5);
    expect(distToSegment(1, 1, 2, 2, 2, 2)).toBeCloseTo(Math.SQRT2);
  });
});
