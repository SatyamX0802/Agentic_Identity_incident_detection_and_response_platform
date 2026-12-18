/** @type {import('tailwindcss').Config} */
// Design tokens: a light, cool-neutral console with one indigo accent (`sentinel`, also the Sentinel source colour).
// `synth` is the amber warning wash; risk uses a red→green scale.
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        fog: "#F3F5F9",
        paper: "#FFFFFF",
        ink: { DEFAULT: "#111827", soft: "#374151" },
        muted: "#5B6474",
        line: "#E1E5EC",
        sentinel: { DEFAULT: "#4338CA", strong: "#3730A3", wash: "#EEF0FD" },
        synth: { DEFAULT: "#8A5A00", wash: "#FBF1DC" },
        // Dark navigation surfaces (sidebar, sign-in panel).
        night: { DEFAULT: "#0F172A", soft: "#1E293B", line: "#273449", text: "#CBD5E1", muted: "#94A3B8", accent: "#A5B4FC" },
        risk: { critical: "#B3261E", high: "#C4581A", medium: "#8C7A00", low: "#3D7A4F" },
        ok: "#2F6B45",
        bad: "#A3261E",
        warn: "#8A5A00",
      },
      fontFamily: {
        sans: ['"Atkinson Hyperlegible"', '"Segoe UI"', "system-ui", "-apple-system", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
      fontSize: {
        // Modular scale (1.2) around a 15px base for long reading sessions.
        xs: ["12px", "16px"],
        sm: ["13px", "19px"],
        base: ["15px", "23px"],
        lg: ["18px", "26px"],
        xl: ["21.6px", "28px"],
        "2xl": ["26px", "32px"],
      },
    },
  },
  plugins: [],
};
