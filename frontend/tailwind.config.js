/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        abyss: "#040b16",
        pelagicTeal: "#0d9488",
        biolumCyan: "#22d3ee",
      },
      animation: {
        "sonar-ping": "sonarPing 2.4s cubic-bezier(0, 0, 0.2, 1) infinite",
      },
      keyframes: {
        sonarPing: {
          "0%": { transform: "scale(0.85)", opacity: "0.8" },
          "75%, 100%": { transform: "scale(2.1)", opacity: "0" },
        },
      },
    },
  },
  plugins: [],
};
