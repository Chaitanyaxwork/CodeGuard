import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const marketingRoot = fileURLToPath(new URL("./marketing", import.meta.url));

export default defineConfig({
  root: marketingRoot,
  publicDir: "public",
  base: "/",
  server: {
    host: "127.0.0.1",
    port: 3001,
    strictPort: true,
  },
  preview: {
    host: "127.0.0.1",
    port: 4174,
    strictPort: true,
  },
  build: {
    outDir: fileURLToPath(new URL("./dist/marketing", import.meta.url)),
    emptyOutDir: true,
    modulePreload: { polyfill: false },
    rollupOptions: { input: Object.fromEntries(["index", "downloads/index", "docs/index", "privacy/index", "demo/index", "scan/index", "404"].map(name => [name, fileURLToPath(new URL(`./marketing/${name}.html`, import.meta.url))])) },
  },
});
