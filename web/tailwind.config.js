/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        obsidian: "#000000",
        rail: "#050505",
        panel: "#0A0A0A",
        well: "#030303",
        hairline: "rgba(255,255,255,0.12)",
        "hairline-strong": "rgba(255,255,255,0.24)",
        "ink-primary": "#FFFFFF",
        "ink-secondary": "#E6E6E6",
        "ink-muted": "#949494",
        crimson: "#C81B1C",
        "crimson-dark": "#B01617",
      },
      fontFamily: {
        sans: ["'JetBrains Mono'", "ui-monospace", "SFMono-Regular", "monospace"],
        display: ["'Space Grotesk'", "system-ui", "sans-serif"],
        mono: ["'JetBrains Mono'", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      borderRadius: {
        none: "0px",
        sm: "0px",
        DEFAULT: "0px",
        md: "0px",
        lg: "0px",
        xl: "0px",
      },
    },
  },
  plugins: [],
};
