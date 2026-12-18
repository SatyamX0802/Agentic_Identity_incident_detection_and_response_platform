/** Line icons (24px grid, drawn with the current text colour). */
const PATHS = {
  overview: ["M4 4h6v6H4z", "M14 4h6v6h-6z", "M4 14h6v6H4z", "M14 14h6v6h-6z"],
  incidents: ["M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z", "M12 8v4", "M12 15.5v.5"],
  evidence: ["M11 5a6 6 0 1 0 0 12 6 6 0 0 0 0-12z", "M20 20l-4.7-4.7"],
  approvals: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M8.5 12.5l2.5 2.5 4.5-5"],
  actions: ["M13 3L5 14h6l-1 7 8-11h-6z"],
  integrations: ["M6 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z", "M18 3.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z",
    "M18 15.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z", "M8.2 11l7.6-4", "M8.2 13l7.6 4"],
  audit: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M12 7v5l3 2"],
  users: ["M12 4.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7z", "M5 20c1.5-3.5 4-5 7-5s5.5 1.5 7 5"],
  collapse: ["M15 6l-6 6 6 6"],
  expand: ["M9 6l6 6-6 6"],
  signout: ["M14 4h5v16h-5", "M10 8l-4 4 4 4", "M6 12h10"],
  alert: ["M12 4l9 16H3z", "M12 10v4", "M12 17v.5"],
  activity: ["M3 12h4l3-7 4 14 3-7h4"],
} as const;

export type IconName = keyof typeof PATHS;

export function Icon({ name, className = "h-5 w-5" }: { name: IconName; className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" strokeLinejoin="round"
         className={`shrink-0 ${className}`} aria-hidden>
      {PATHS[name].map((d) => <path key={d} d={d} />)}
    </svg>
  );
}
