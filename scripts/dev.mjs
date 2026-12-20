import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const port = process.env.TIMES_PORT || "8798";
const stateDir = process.env.TIMES_STATE_DIR || path.join(root, ".wrangler/dev-state");
const tmpDir = path.join(root, ".wrangler/tmp");
fs.mkdirSync(tmpDir, { recursive: true });
const childEnv = { ...process.env, TMPDIR: tmpDir };

const devVars = path.join(root, ".dev.vars");
const devVarsExample = path.join(root, ".dev.vars.example");
if (!fs.existsSync(devVars) && fs.existsSync(devVarsExample)) {
  fs.copyFileSync(devVarsExample, devVars);
}

function runSync(cmd, args) {
  const res = spawnSync(cmd, args, { cwd: root, env: childEnv, stdio: "inherit" });
  if (res.status !== 0) process.exit(res.status ?? 1);
}

runSync("npm", ["run", "build:web"]);
runSync("npx", [
  "wrangler",
  "d1",
  "migrations",
  "apply",
  "times",
  "--local",
  "--persist-to",
  stateDir,
  "--config",
  "config/wrangler.dev.jsonc",
]);

const child = spawn(
  "npx",
  [
    "wrangler",
    "dev",
    "--config",
    "config/wrangler.dev.jsonc",
    "--env-file",
    devVars,
    "--port",
    port,
    "--persist-to",
    stateDir,
  ],
  { cwd: root, env: childEnv, stdio: "inherit" },
);

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    child.kill(sig);
  });
}
child.on("exit", (code) => process.exit(code ?? 0));
