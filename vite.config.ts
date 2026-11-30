import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true },
  build: {
    sourcemap: false,
    // The app's own files, kept apart from the website's in the same build.
    assetsDir: "app",
    // Every webview the app runs in, and every browser the site supports,
    // has top-level await.
    target: "es2022",
    // The largest chunk is the PDF export, which embeds the report typeface
    // and loads only when a report is saved.
    chunkSizeWarningLimit: 720,
    rollupOptions: {
      // The app, and the demo of its screens the website embeds.
      input: { app: "index.html", demo: "demo.html" },
      onwarn(warning, warn) {
        // Misplaced /*#__PURE__*/ comments inside dependencies are dropped
        // by Rollup with no effect on the bundle; report only our own.
        if (
          warning.code === "INVALID_ANNOTATION" &&
          warning.id?.includes("/node_modules/")
        )
          return;
        warn(warning);
      },
    },
  },
});
