import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    setupFiles: ["./dashboard/src/testSetup.ts"],
    clearMocks: true,
    restoreMocks: true,
    testTimeout: 10000,
  },
});
