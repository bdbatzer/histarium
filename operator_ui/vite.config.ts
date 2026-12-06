import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

// The build output is committed (control_plane/src/operator_app/static), so the control-plane image needs no Node.
// File names are fixed (no content hashes): the control plane serves everything with `Cache-Control: no-store`.
const outDir = fileURLToPath(new URL("../control_plane/src/operator_app/static", import.meta.url));

export default defineConfig({
  base: "/static/",
  publicDir: "public",
  esbuild: { jsx: "automatic", jsxImportSource: "preact" },
  build: {
    outDir,
    emptyOutDir: true,
    target: "es2022",
    sourcemap: false,
    cssCodeSplit: false,
    modulePreload: false,
    assetsInlineLimit: 0, // CSP: no data: fonts, nothing inline
    rollupOptions: {
      output: {
        entryFileNames: "app.js",
        chunkFileNames: "chunk-[name].js",
        assetFileNames: (info) => (info.names?.some((n) => n.endsWith(".css")) ? "app.css" : "assets/[name][extname]"),
      },
    },
  },
  test: {
    environment: "happy-dom",
    include: ["tests/**/*.test.ts", "tests/**/*.test.tsx"],
  },
});
