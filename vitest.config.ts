import { readFileSync } from "node:fs";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    {
      name: "yaml-text",
      enforce: "pre",
      load(id) {
        const path = id.split("?")[0] ?? id;
        if (!path.endsWith(".yaml") && !path.endsWith(".yml")) return null;
        return `export default ${JSON.stringify(readFileSync(path, "utf8"))}`;
      },
    },
  ],
  test: {
    environment: "node",
    include: ["packages/**/*.test.ts", "apps/**/*.test.ts"],
    coverage: {
      provider: "v8",
      reporter: ["text", "json-summary"],
      include: [
        "packages/core/src/**/*.ts",
        "packages/demo/src/**/*.ts",
        "packages/cli/src/**/*.ts",
        "apps/worker/src/**/*.ts",
      ],
      exclude: ["**/*.test.ts", "**/*.d.ts"],
      thresholds: {
        lines: 80,
        functions: 75,
        branches: 70,
        statements: 80,
      },
    },
  },
});
