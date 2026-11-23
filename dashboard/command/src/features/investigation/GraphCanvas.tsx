import { useEffect, useMemo, useRef, useState } from "react";
import type { Graph } from "../../lib/types";
import { hitTest, layoutGraph, type Hit } from "./layout";

const css = (n: string, d: string) => (typeof document === "undefined" ? d : getComputedStyle(document.documentElement).getPropertyValue(n).trim() || d);

/** Canvas renderer: one bitmap instead of thousands of DOM nodes. Wheel zooms around the cursor, drag pans, labels appear with zoom
 *  (level of detail) except for the focus and the selection. */
export function GraphCanvas({ graph, selected, onSelect, height = 480 }: { graph: Graph; selected: Hit; onSelect: (h: Hit) => void; height?: number }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const layout = useMemo(() => layoutGraph(graph.nodes, graph.edges), [graph]);
  const [view, setView] = useState({ k: 1, x: 20, y: 10 });
  const drag = useRef<{ x: number; y: number; moved: boolean } | null>(null);

  useEffect(() => {                                       // fit the whole graph into the canvas when a new one arrives
    const w = ref.current?.clientWidth || 800;
    const k = Math.max(0.25, Math.min(1.4, (w - 40) / Math.max(1, layout.width), (height - 30) / Math.max(1, layout.height)));
    setView({ k, x: Math.max(20, (w - layout.width * k) / 2), y: Math.max(15, (height - layout.height * k) / 2) });
  }, [graph, layout, height]);
  useEffect(() => {
    const cv = ref.current; const ctx = cv?.getContext("2d"); if (!cv || !ctx) return;
    const dpr = window.devicePixelRatio || 1; const w = cv.clientWidth, h = height;
    cv.width = w * dpr; cv.height = h * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, w, h);
    ctx.translate(view.x, view.y); ctx.scale(view.k, view.k);
    const line = css("--line", "#d9dde3"), text = css("--text", "#17202b"), muted = css("--muted", "#5b6676"), accent = css("--accent", "#1f5fd1"), crit = css("--crit", "#b42318"), high = css("--high", "#b54708");
    ctx.font = "12px system-ui, sans-serif"; ctx.textBaseline = "middle";
    for (const e of layout.edges) {
      const a = layout.placed.get(e.source)!, b = layout.placed.get(e.target)!; const sel = selected?.type === "edge" && selected.id === e.id;
      ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.lineWidth = sel ? 3 : e.kind === "spawn" ? 1.6 : 1; ctx.strokeStyle = sel ? accent : e.kind === "connect" ? high : line;
      ctx.setLineDash(e.kind === "file" ? [4, 3] : []); ctx.stroke(); ctx.setLineDash([]);
    }
    for (const p of layout.placed.values()) {
      const n = p.node; const sel = selected?.type === "node" && selected.id === n.id;
      ctx.beginPath();
      if (n.kind === "process") ctx.arc(p.x, p.y, p.r, 0, 6.2832); else ctx.rect(p.x - p.r, p.y - p.r, p.r * 2, p.r * 2);
      ctx.fillStyle = n.kind === "process" ? ((n.max_score ?? 0) >= 90 ? crit : (n.max_score ?? 0) >= 70 ? high : n.observed_events === false ? line : accent) : n.kind === "network" ? high : muted;
      ctx.globalAlpha = n.observed_events === false ? 0.5 : 1; ctx.fill(); ctx.globalAlpha = 1;
      if (n.focus || sel) { ctx.lineWidth = 2.5; ctx.strokeStyle = text; ctx.stroke(); }
      if (view.k >= 0.45 || n.focus || sel) { ctx.fillStyle = text; ctx.fillText(n.label.length > 28 ? n.label.slice(0, 27) + "…" : n.label, p.x + p.r + 6, p.y); }
    }
  }, [layout, view, selected, height]);

  const world = (ev: { clientX: number; clientY: number }) => { const r = ref.current!.getBoundingClientRect(); return { x: (ev.clientX - r.left - view.x) / view.k, y: (ev.clientY - r.top - view.y) / view.k }; };
  return (
    <canvas ref={ref} role="img" aria-label={`Evidence graph: ${graph.nodes.length} nodes, ${graph.edges.length} links`} style={{ width: "100%", height, display: "block", cursor: "grab", touchAction: "none" }}
      onWheel={(e) => { e.preventDefault(); const r = ref.current!.getBoundingClientRect(); const k = Math.max(0.2, Math.min(4, view.k * (e.deltaY < 0 ? 1.1 : 1 / 1.1)));
        const mx = e.clientX - r.left, my = e.clientY - r.top; setView({ k, x: mx - ((mx - view.x) / view.k) * k, y: my - ((my - view.y) / view.k) * k }); }}
      onPointerDown={(e) => { (e.target as Element).setPointerCapture?.(e.pointerId); drag.current = { x: e.clientX, y: e.clientY, moved: false }; }}
      onPointerMove={(e) => { const d = drag.current; if (!d) return; const dx = e.clientX - d.x, dy = e.clientY - d.y; if (Math.abs(dx) + Math.abs(dy) > 3) d.moved = true;
        if (d.moved) { d.x = e.clientX; d.y = e.clientY; setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy })); } }}
      onPointerUp={(e) => { const d = drag.current; drag.current = null; if (d && !d.moved) { const w = world(e); onSelect(hitTest(layout, w.x, w.y, 6 / view.k)); } }} />
  );
}
