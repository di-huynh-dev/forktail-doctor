import { readFileSync } from "node:fs";
import tailwind from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { preview } from "./tests/sandbox.ts";

export default defineConfig({
  base: "./",
  html: { cspNonce: "DOCTOR_STYLE_NONCE" },
  plugins: [
    react(),
    tailwind(),
    {
      name: "doctor-mark",
      async configureServer(server) {
        if (!process.env.VITEST) {
          const samples = await preview();
          server.middlewares.use((req, res, next) => {
            const json = samples.get(req.url ?? "");
            if (!json) return next();
            res.setHeader("Content-Type", "application/json");
            res.end(json);
          });
        }
        server.middlewares.use("/icon.svg", (_req, res) => {
          res.setHeader("Content-Type", "image/svg+xml");
          res.end(
            readFileSync(new URL("../../crates/doctor-cli/src/dashboard/mark.svg", import.meta.url)),
          );
        });
      },
    },
  ],
  server: { host: "127.0.0.1" },
  build: {
    cssCodeSplit: false,
    modulePreload: false,
    rolldownOptions: { output: { entryFileNames: "app.js", assetFileNames: "[name][extname]" } },
  },
});
