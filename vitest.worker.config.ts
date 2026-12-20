import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";
import path from "node:path";

export default defineConfig(async () => {
  const migrations = await readD1Migrations(path.join(import.meta.dirname, "migrations"));

  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.jsonc" },
        miniflare: {
          compatibilityDate: "2026-09-01",
          bindings: {
            TEST_MIGRATIONS: migrations,
            APP_ORIGIN: "https://times.2-38.com",
            WEBAUTHN_RP_ID: "times.2-38.com",
            WEBAUTHN_RP_NAME: "times",
            REGISTRATION_MODE: "open",
            ACCOUNT_MAX_BYTES: "5368709120",
            ACCOUNT_MAX_ITEMS: "5000",
            GLOBAL_MAX_BYTES: "53687091200",
            RATE_LIMIT_SECRET: "test-rate-limit-secret-minimum-32-chars-0123456789abcdef",
          },
        },
      }),
    ],
    test: {
      include: ["tests/worker/**/*.test.ts"],
      setupFiles: ["./tests/worker/setup.ts"],
    },
  };
});
