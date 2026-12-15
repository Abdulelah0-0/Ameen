import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vinext from "vinext";
import { defineConfig } from "vite";
import { sites } from "./build/sites-vite-plugin.ts";

const SITE_CREATOR_PLACEHOLDER_DATABASE_ID =
  "00000000-0000-4000-8000-000000000000";

const hostingFile = new URL("./.openai/hosting.json", import.meta.url);
const { d1, r2 } = existsSync(hostingFile)
  ? JSON.parse(readFileSync(hostingFile, "utf8")) as { d1?: string | null; r2?: string | null }
  : {};

// macOS Seatbelt blocks FSEvents, so Codex previews need polling for HMR.
const isCodexSeatbeltSandbox = process.env.CODEX_SANDBOX === "seatbelt";

const localBindingConfig = {
  entrypoint: "./worker/index.ts",
  compatibilityFlags: ["nodejs_compat"],
  env: {
    ...(d1 ? { [d1]: { type: "d1" as const, name: "site-creator-d1", id: SITE_CREATOR_PLACEHOLDER_DATABASE_ID } } : {}),
    ...(r2 ? { [r2]: { type: "r2" as const, name: "site-creator-r2" } } : {}),
  },
};

export default defineConfig(async () => {
  // Keep Wrangler and Miniflare state project-local. These are non-secret tool
  // settings; application environment belongs in ignored `.env*` files.
  process.env.WRANGLER_WRITE_LOGS ??= "false";
  process.env.WRANGLER_LOG_PATH ??= ".wrangler/logs";
  process.env.CLOUDFLARE_DEV_REGISTRY_PATH ??= fileURLToPath(new URL("./.wrangler/registry", import.meta.url));

  // Wrangler snapshots its log path while the Cloudflare plugin is imported.
  const { cloudflare } = await import("@cloudflare/vite-plugin");

  return {
    server: {
      host: "127.0.0.1",
      allowedHosts: ["terminal.local"],
      ...(isCodexSeatbeltSandbox
        ? { watch: { useFsEvents: false, usePolling: true } }
        : {}),
    },
    plugins: [
      vinext(),
      sites(),
      cloudflare({
        viteEnvironment: { name: "rsc", childEnvironments: ["ssr"] },
        inspectorPort: false,
        config: (loaded) => ({
          ...loaded,
          worker: {
            ...loaded.worker,
            name: loaded.worker?.name ?? "ameen-privacy",
            compatibilityDate: loaded.worker?.compatibilityDate ?? "2026-11-01",
            ...localBindingConfig,
            env: { ...loaded.worker?.env, ...localBindingConfig.env },
          },
        }),
      }),
    ],
  };
});
