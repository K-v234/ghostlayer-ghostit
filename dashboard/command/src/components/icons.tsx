import type { ReactNode } from "react";

/** 18px line icons, one stroke weight, currentColor. Decorative: the label next to each icon carries the meaning. */
const I = ({ children }: { children: ReactNode }) => (
  <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden focusable="false">{children}</svg>
);
export const icons: Record<string, JSX.Element> = {
  command: <I><rect x="3" y="3" width="7" height="9" rx="1.5" /><rect x="14" y="3" width="7" height="5" rx="1.5" /><rect x="14" y="12" width="7" height="9" rx="1.5" /><rect x="3" y="16" width="7" height="5" rx="1.5" /></I>,
  investigate: <I><circle cx="11" cy="11" r="6.5" /><path d="m20 20-4.2-4.2" /></I>,
  response: <I><path d="M12 3 4 6v5.5c0 4.6 3.2 8.2 8 9.5 4.8-1.3 8-4.9 8-9.5V6l-8-3Z" /><path d="m9 12 2 2 4-4" /></I>,
  endpoints: <I><rect x="3" y="4" width="18" height="12" rx="1.8" /><path d="M8 20h8M12 16v4" /></I>,
  deception: <I><path d="M12 3c3 3 6 5 6 9a6 6 0 0 1-12 0c0-4 3-6 6-9Z" /><path d="M12 14v3" /></I>,
  defence: <I><path d="M4 12h3l2-6 4 12 2-6h5" /></I>,
  neuro: <I><circle cx="6" cy="7" r="2" /><circle cx="18" cy="7" r="2" /><circle cx="12" cy="17" r="2" /><path d="m7.6 8.4 3.2 7M16.4 8.4l-3.2 7M8 7h8" /></I>,
  collective: <I><circle cx="9" cy="9" r="3" /><circle cx="17" cy="10" r="2.2" /><path d="M3 19c.5-3 3-4.5 6-4.5s5.5 1.5 6 4.500M16 14.500c2.5 0 4.5 1.2 5 3.5" /></I>,
  trust: <I><rect x="5" y="10" width="14" height="10" rx="2" /><path d="M8 10V7a4 4 0 0 1 8 0v3" /></I>,
  operator: <I><circle cx="12" cy="8" r="3.5" /><path d="M5 20c.8-3.6 3.7-5.5 7-5.500s6.2 1.9 7 5.5" /></I>,
  search: <I><circle cx="11" cy="11" r="6.5" /><path d="m20 20-4.2-4.2" /></I>,
  sun: <I><circle cx="12" cy="12" r="4" /><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6 7 7M17 17l1.4 1.400M5.6 18.4 7 17M17 7l1.4-1.4" /></I>,
  moon: <I><path d="M20 14.500A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.500Z" /></I>,
  auto: <I><circle cx="12" cy="12" r="8" /><path d="M12 4v16" /><path d="M12 4a8 8 0 0 1 0 16Z" fill="currentColor" stroke="none" /></I>,
  out: <I><path d="M14 4h5v16h-5M10 8l-4 4 4 4M6 12h10" /></I>,
};
