/// <reference types="vitest" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  base: "./",                                    // served under /command/ by Ghost Core; hash routes need no server fallback
  plugins: [react()],
  server: { proxy: { "/api": "http://localhost:8001" } },
  build: { outDir: "dist", sourcemap: false, rollupOptions: { output: { manualChunks: { vendor: ["react", "react-dom", "react-router-dom", "@tanstack/react-query", "@tanstack/react-virtual", "zustand"] } } } },
  test: { environment: "jsdom", globals: false, setupFiles: [], include: ["src/**/*.test.{ts,tsx}"] },
});
