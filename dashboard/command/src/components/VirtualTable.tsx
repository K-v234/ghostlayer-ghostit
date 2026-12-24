import { useRef, type ReactNode } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";

export interface Column<T> { key: string; header: string; width: string; cell: (row: T) => ReactNode }
interface Props<T> {
  rows: T[]; columns: Column<T>[]; rowKey: (r: T) => string | number; height?: number; rowHeight?: number;
  onNearEnd?: () => void; label: string; onRowClick?: (r: T) => void;
}

/** Windowed table: only the visible rows exist in the DOM, so ten thousand rows cost the same as thirty. */
export function VirtualTable<T>({ rows, columns, rowKey, height = 420, rowHeight = 34, onNearEnd, label, onRowClick }: Props<T>) {
  const ref = useRef<HTMLDivElement>(null);
  const v = useVirtualizer({ count: rows.length, getScrollElement: () => ref.current, estimateSize: () => rowHeight, overscan: 8 });
  const grid = columns.map((c) => c.width).join(" ");
  return (
    <div className="vtable" role="table" aria-label={label} aria-rowcount={rows.length}>
      <div className="vt-head" role="row" style={{ gridTemplateColumns: grid }}>
        {columns.map((c) => <div key={c.key} role="columnheader">{c.header}</div>)}
      </div>
      <div ref={ref} className="vt-scroll" role="rowgroup" style={{ height }} tabIndex={0}
        onScroll={(e) => { const el = e.currentTarget; if (onNearEnd && el.scrollHeight - el.scrollTop - el.clientHeight < rowHeight * 6) onNearEnd(); }}>
        <div role="presentation" style={{ height: v.getTotalSize(), position: "relative" }}>
          {v.getVirtualItems().map((vi) => {
            const r = rows[vi.index];
            return (
              <div key={rowKey(r)} role="row" className={`vt-row ${onRowClick ? "clickable" : ""}`} onClick={() => onRowClick?.(r)}
                tabIndex={onRowClick ? 0 : undefined}
                onKeyDown={onRowClick ? (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onRowClick(r); } } : undefined}
                style={{ position: "absolute", top: 0, left: 0, right: 0, height: vi.size, transform: `translateY(${vi.start}px)`, gridTemplateColumns: grid }}>
                {columns.map((c) => <div key={c.key} role="cell">{c.cell(r)}</div>)}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
