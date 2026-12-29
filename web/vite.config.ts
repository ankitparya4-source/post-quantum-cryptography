import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ command }) => ({
  plugins: [
    react(),
    // Vite dev server injects CSS as inline <style> tags; allow 'unsafe-inline' ONLY in dev serve.
    // Production builds keep strict `style-src 'self'` matching Caddyfile.
    ...(command === "serve"
      ? [
          {
            name: "dev-csp-styles",
            transformIndexHtml(html: string) {
              return html.replace("style-src 'self';", "style-src 'self' 'unsafe-inline';");
            },
          },
        ]
      : []),
  ],
  worker: {
    format: "es",
  },
  build: {
    // Gate 1 #17: disable production source maps
    sourcemap: false,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "https://localhost:8443",
        changeOrigin: true,
        secure: false,
      },
      "/.well-known": {
        target: "https://localhost:8443",
        changeOrigin: true,
        secure: false,
      },
    },
  },
}));
