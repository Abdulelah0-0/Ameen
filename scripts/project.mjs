import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const [command, ...args] = process.argv.slice(2);

function cli(packageName, args, timeout) {
  const packageFile = join(root, "node_modules", packageName, "package.json");
  const { bin } = JSON.parse(readFileSync(packageFile, "utf8"));
  const executable = join(dirname(packageFile), typeof bin === "string" ? bin : bin[packageName]);
  const result = spawnSync(process.execPath, [executable, ...args], { cwd: root, stdio: "inherit", timeout });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}

async function validate() {
  const artifact = new URL("../.cloudflare/output/v1/workers/default/", import.meta.url);
  const worker = JSON.parse(readFileSync(new URL("worker.config.json", artifact), "utf8"));
  if (!existsSync(new URL("bundle/index.js", artifact)) || worker.manifest?.mainModule !== "index.js") {
    throw new Error("The Cloudflare Worker entry is missing from the build.");
  }
  const manifest = new URL("../dist/.openai/hosting.json", import.meta.url);
  if (existsSync(new URL("../.openai/hosting.json", import.meta.url))) {
    JSON.parse(readFileSync(manifest, "utf8"));
  }
  console.log("Verified the Cloudflare Worker build.");
}

try {
  switch (command) {
    case "dev":
      cli("vite", args);
      break;
    case "build":
      cli("vite", ["build", ...args], 180_000);
      await validate();
      break;
    case "start":
      cli("vite", ["preview", ...args]);
      break;
    case "validate":
      await validate();
      break;
    default:
      throw new Error("Usage: node scripts/project.mjs <dev|build|start|validate>");
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
}
