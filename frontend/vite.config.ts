import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: Number(process.env.AGENTSHIELD_WEB_PORT ?? 3700),
    strictPort: true,
    host: "127.0.0.1",
    // The API stays on its own port; the dev server forwards /api so the browser sees one origin.
    proxy: { "/api": { target: process.env.AGENTSHIELD_API ?? "http://127.0.0.1:8700", changeOrigin: false } },
  },
  test: { environment: "jsdom", globals: false, include: ["src/**/*.test.{ts,tsx}"] },
});
