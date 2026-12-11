import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// npm run dev: UI on 5173, API from the bridge (wh_console_web.py) on 8765
export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/api": "http://127.0.0.1:8765" } },
  build: { outDir: "dist", emptyOutDir: true },
});
