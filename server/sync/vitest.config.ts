import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: { exclude: ["**/*.mjs", "node_modules/**"] },
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: { bindings: {
        ADMIN_KEY: "test-admin-key",
        CA_PEM: "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n",
      } },
    }),
  ],
});
