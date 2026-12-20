import path from "node:path"
import { defineConfig } from "vitest/config"

// Unit tests of the interface helpers (no browser: Node only).
export default defineConfig({
  resolve: {
    alias: { "@": path.resolve(__dirname, "./src") },
  },
  test: {
    include: ["src/**/*.test.ts"],
    environment: "node",
  },
})
