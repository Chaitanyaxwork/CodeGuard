import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const dashboardRoot = fileURLToPath(new URL("./dashboard", import.meta.url));

export default defineConfig({
  root: dashboardRoot,
  plugins: [react()],
  server: {
    proxy: { "/api": { target: "http://127.0.0.1:8765", changeOrigin: true } },
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
  },
  preview: {
    host: "127.0.0.1",
    port: 4173,
    strictPort: true,
  },
  build: {
    outDir: fileURLToPath(new URL("./dist/dashboard", import.meta.url)),
    emptyOutDir: true,
  },
});
