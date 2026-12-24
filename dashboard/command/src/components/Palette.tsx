import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { icons } from "./icons";

export interface Dest { to: string; label: string; group: string; icon: string }

/** Ctrl/Cmd+K to jump to any workspace you may open. Arrow keys move, Enter opens, Escape closes. */
export function Palette({ dests, open, onClose }: { dests: Dest[]; open: boolean; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [i, setI] = useState(0);
  const nav = useNavigate();
  const input = useRef<HTMLInputElement>(null);
  const list = useMemo(() => {
    const s = q.trim().toLowerCase();
    return s ? dests.filter((d) => d.label.toLowerCase().includes(s) || d.group.toLowerCase().includes(s)) : dests;
  }, [dests, q]);
  useEffect(() => { if (open) { setQ(""); setI(0); setTimeout(() => input.current?.focus(), 0); } }, [open]);
  useEffect(() => setI(0), [q]);
  if (!open) return null;
  const go = (d?: Dest) => { if (d) { nav(d.to); onClose(); } };
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") { e.preventDefault(); onClose(); }
    else if (e.key === "ArrowDown") { e.preventDefault(); setI((x) => Math.min(list.length - 1, x + 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setI((x) => Math.max(0, x - 1)); }
    else if (e.key === "Enter") { e.preventDefault(); go(list[i]); }
  };
  return (
    <div className="palette-scrim" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="palette" role="dialog" aria-modal="true" aria-label="Jump to a workspace" onKeyDown={onKey}>
        <div className="palette-input">
          {icons.search}
          <input ref={input} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Jump to a workspace" aria-label="Jump to a workspace"
            role="combobox" aria-expanded="true" aria-controls="palette-list" aria-activedescendant={list[i] ? `pal-${i}` : undefined} />
          <kbd>Esc</kbd>
        </div>
        <ul id="palette-list" role="listbox">
          {list.length === 0 && <li className="palette-empty">No workspace matches “{q}”.</li>}
          {list.map((d, n) => (
            <li key={d.to} id={`pal-${n}`} role="option" aria-selected={n === i} className={n === i ? "on" : ""} onMouseEnter={() => setI(n)} onClick={() => go(d)}>
              {icons[d.icon]}<span>{d.label}</span><span className="palette-group">{d.group}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
