export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        obsidian: "#070b14",
        panel: "#0f1729",
        panelAlt: "#141f36",
        borderSubtle: "#22304d",
      },
      fontFamily: {
        mono: ['"JetBrains Mono"', '"Cascadia Code"', "ui-monospace", "monospace"],
      },
    },
  },
  plugins: [],
};
