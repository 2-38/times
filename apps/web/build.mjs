import esbuild from "esbuild";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";

const root = path.dirname(new URL(import.meta.url).pathname);
const repoRoot = path.resolve(root, "../..");
const dist = path.join(root, "dist");

const REPOSITORY = "kandotrun/times";

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function resolveCommit() {
  const envSha = process.env.GITHUB_SHA || process.env.TIMES_BUILD_COMMIT;
  if (envSha && /^[0-9a-f]{40}$/i.test(envSha)) {
    return envSha.toLowerCase();
  }
  try {
    const sha = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (/^[0-9a-f]{40}$/i.test(sha)) return sha.toLowerCase();
  } catch {
    // No git commits yet during initial bootstrap
  }
  return "0000000000000000000000000000000000000000";
}

function resolveBuiltAt() {
  const envTime = process.env.TIMES_BUILD_TIME;
  if (envTime) return envTime;
  try {
    const iso = execFileSync("git", ["show", "-s", "--format=%cI", "HEAD"], {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (iso) return iso;
  } catch {
    // Fallback when no git history exists yet
  }
  return "1970-01-01T00:00:00Z";
}

await fs.rm(dist, { recursive: true, force: true });
await fs.mkdir(dist, { recursive: true });

const result = await esbuild.build({
  entryPoints: {
    app: path.join(root, "src/app/main.ts"),
    sw: path.join(root, "src/app/service-worker.ts"),
  },
  bundle: true,
  format: "esm",
  target: "es2022",
  splitting: false,
  minify: true,
  sourcemap: false,
  outdir: path.join(dist, "assets"),
  entryNames: "[name].[hash]",
  metafile: true,
  legalComments: "none",
});

const outputs = Object.keys(result.metafile.outputs);
const appEntry = outputs.find((f) => /[/\\]app\.[A-Za-z0-9_-]+\.js$/.test(f));
const swEntry = outputs.find((f) => /[/\\]sw\.[A-Za-z0-9_-]+\.js$/.test(f));
if (!appEntry || !swEntry) {
  throw new Error("web build: missing app or sw bundle");
}

const appFile = path.basename(appEntry);
const swFile = path.basename(swEntry);

// Service worker lives at /sw.js (unhashed); remove duplicate hashed sw asset from assets/
await fs.copyFile(path.join(dist, "assets", swFile), path.join(dist, "sw.js"));
await fs.rm(path.join(dist, "assets", swFile), { force: true });

for (const file of [
  "index.html",
  "styles.css",
  "manifest.webmanifest",
  "icon.svg",
  "SKILL.md",
  "_headers",
]) {
  await fs.copyFile(path.join(root, "static", file), path.join(dist, file));
}

// Keep Worker's embedded SKILL.md string strictly in sync with static/SKILL.md
const skillMdText = await fs.readFile(path.join(root, "static", "SKILL.md"), "utf8");
const generatedSkillDir = path.join(repoRoot, "apps/worker/src/generated");
await fs.mkdir(generatedSkillDir, { recursive: true });
await fs.writeFile(
  path.join(generatedSkillDir, "skill-content.ts"),
  `// Auto-generated from apps/web/static/SKILL.md by apps/web/build.mjs. Do not edit directly.\nexport const SKILL_VERSION = "0.2.0";\nexport const SKILL_URI = "skill://times/SKILL.md";\nexport const SKILL_MD = ${JSON.stringify(skillMdText)};\n`,
);

const html = await fs.readFile(path.join(dist, "index.html"), "utf8");
await fs.writeFile(
  path.join(dist, "index.html"),
  html.replace("__APP_BUNDLE__", `assets/${appFile}`),
);

// Generate deterministic build manifest covering every delivered static file
const manifestTargets = [
  ["/", path.join(dist, "index.html")],
  [`/assets/${appFile}`, path.join(dist, "assets", appFile)],
  ["/sw.js", path.join(dist, "sw.js")],
  ["/styles.css", path.join(dist, "styles.css")],
  ["/manifest.webmanifest", path.join(dist, "manifest.webmanifest")],
  ["/icon.svg", path.join(dist, "icon.svg")],
  ["/SKILL.md", path.join(dist, "SKILL.md")],
];

const files = {};
for (const [urlPath, diskPath] of manifestTargets) {
  const raw = await fs.readFile(diskPath);
  files[urlPath] = sha256Hex(raw);
}

const manifest = {
  schema: 1,
  service: "times",
  repository: REPOSITORY,
  commit: resolveCommit(),
  builtAt: resolveBuiltAt(),
  files,
};

const wellKnownDir = path.join(dist, ".well-known");
await fs.mkdir(wellKnownDir, { recursive: true });
await fs.writeFile(
  path.join(wellKnownDir, "build-manifest.json"),
  JSON.stringify(manifest, null, 2) + "\n",
);

const totalBytes = Object.values(result.metafile.outputs).reduce((sum, o) => sum + o.bytes, 0);
console.log(
  `web build complete: ${(totalBytes / 1024).toFixed(1)} KiB, manifest commit ${manifest.commit.slice(0, 12)} (${Object.keys(files).length} files)`,
);
