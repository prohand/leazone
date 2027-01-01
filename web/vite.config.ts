import path from "node:path"
import { defineConfig, type Plugin } from "vite"
import react from "@vitejs/plugin-react"
import tailwindcss from "@tailwindcss/vite"

const backend = "https://localhost:8443"

/*
 * The production CSP (style-src 'self') blocks <style> elements created at
 * runtime. Two dependencies inject one; their CSS is shipped in the bundled
 * stylesheet instead (see src/index.css), so we turn the injection off to
 * avoid CSP violation reports.
 */
function noRuntimeStyleTags(): Plugin {
  return {
    name: "leazone-no-runtime-style-tags",
    enforce: "pre",
    apply: "build",
    transform(code, id) {
      if (/node_modules[\\/]sonner[\\/]dist[\\/]index\.m?js$/.test(id)) {
        return code.replace(/^__insertCSS\("(?:[^"\\]|\\.)*"\);?$/m, "")
      }
      if (/node_modules[\\/]react-style-singleton[\\/]dist[\\/].*singleton\.js$/.test(id)) {
        return code.replace("if (!document)\n        return null;", "return null;")
      }
      return null
    },
  }
}

type GetModuleInfo = (id: string) => { importers: string[] } | null

/** True for a module loaded at startup: src/main.tsx and what it imports, directly or not (lazy pages excluded). */
function inStartup(id: string, getModuleInfo: GetModuleInfo, seen = new Set<string>()): boolean {
  if (/[\\/]src[\\/]main\.tsx$/.test(id)) return true
  if (seen.has(id)) return false
  seen.add(id)
  return !!getModuleInfo(id)?.importers.some((i) => inStartup(i, getModuleInfo, seen))
}

export default defineConfig({
  base: "/",
  plugins: [react(), tailwindcss(), noRuntimeStyleTags()],
  resolve: {
    alias: { "@": path.resolve(import.meta.dirname, "./src") },
  },
  server: {
    proxy: {
      "/api": { target: backend, changeOrigin: true, secure: false },
      "/health": { target: backend, changeOrigin: true, secure: false },
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // No inline assets for scripts: CSP forbids inline script; data: images are allowed.
    assetsInlineLimit: 4096,
    chunkSizeWarningLimit: 600,
    rollupOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              // Long-lived vendor chunks; table code stays with the pages that use it.
              name(id) {
                if (!id.includes("node_modules")) return null
                if (/node_modules[\\/](react|react-dom|scheduler|react-router|cookie|set-cookie-parser)[\\/]/.test(id)) return "react"
                if (/node_modules[\\/]@tanstack[\\/](react-query|query-core)[\\/]/.test(id)) return "query"
                if (/node_modules[\\/]@tanstack[\\/](react-table|table-core)[\\/]/.test(id)) return null
                // Logos of sites: big, and loaded only by the pages that show domains.
                if (/node_modules[\\/]simple-icons[\\/]/.test(id)) return null
                return "ui"
              },
            },
            // What every page needs, in one file: with the top-level await of
            // lib/i18n, Rolldown no longer merges these modules by itself
            // (30 small files at startup).
            { name: (id, ctx) => (inStartup(id, (i) => ctx.getModuleInfo(i)) ? "app" : null) },
          ],
        },
      },
    },
  },
})
