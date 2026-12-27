// Exercise the real CLI against generated reports in an isolated temporary data directory.
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import type { ProjectList } from "@doctor/types";

type Run = (...args: string[]) => unknown;

export async function sandbox(prepare?: (run: Run, root: string) => void) {
  const root = mkdtempSync(join(tmpdir(), "doctor-web-"));
  const cli = resolve(
    "../../target/debug",
    process.platform === "win32" ? "forktail-doctor.exe" : "forktail-doctor",
  );
  const data = join(root, "data");
  const app = join(root, "storefront");
  const other = join(root, "worker");
  const input = join(root, "sample.sarif");
  const common = ["--data-dir", data, "--project", app];
  const run = (...args: string[]) => execFileSync(cli, args, { stdio: "pipe" });
  let child: ReturnType<typeof spawn> | undefined;
  async function close() {
    if (child && child.exitCode === null && child.signalCode === null && child.pid) {
      const end = once(child, "exit");
      child.kill();
      await end;
    }
    rmSync(root, { recursive: true, force: true });
  }
  try {
    mkdirSync(app);
    mkdirSync(other);
    run("scope", "set", "--unit", "dependencies=worker", "--data-dir", data, "--project", other);
    run("scope", "set", "--unit", "source-security=web", "--unit", "source-security=worker", ...common);
    const names = [
      "Review query construction",
      "Check request validation",
      "Review route permissions",
      "Check upload limits",
      "Verify the redirect target",
      "Review header defaults",
      "<b>Sample markup</b>",
    ];
    const rules = names.map((text, i) => ({
      id: `sample-${i + 1}`,
      shortDescription: { text },
      properties: { "security-severity": ["9.3", "8.2", "7.7", "6.4", "5.1", "3.0", "2.5"][i] },
    }));
    const results = rules.map(({ id }, i) => ({
      ruleId: id,
      level: "warning",
      message: { text: "Synthetic report" },
      partialFingerprints: { place: id },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: "src/routes.ts" },
            region: { startLine: 10 + i },
          },
        },
      ],
    }));
    for (const [i, n] of [4, 6, 7].entries()) {
      const driver = { name: "Example", rules };
      writeFileSync(
        input,
        JSON.stringify({
          version: "2.1.0",
          runs: [
            {
              tool: { driver },
              invocations: [{ executionSuccessful: true }],
              results: results.slice(0, n),
            },
          ],
        }),
      );
      run(
        "import",
        "--format",
        "sarif",
        "--input",
        input,
        "--category",
        "source-security",
        "--scope",
        "web",
        "--ruleset",
        "sample",
        "--observed-at",
        new Date(Date.now() - (3 - i) * 3600000).toISOString(),
        "--revision",
        "a".repeat(40),
        ...common,
      );
    }
    prepare?.(run, root);
    const server = spawn(cli, ["web", ...common], { stdio: ["ignore", "pipe", "inherit"] });
    child = server;
    const lines = createInterface({ input: server.stdout });
    const line = await Promise.race([
      once(lines, "line").then(([line]) => String(line)),
      once(server, "exit").then(() => {
        throw new Error("Doctor stopped before serving the web app");
      }),
    ]);
    const url = new URL(line.split(" ")[1] ?? "");
    return { url, close };
  } catch (e) {
    await close();
    throw e;
  }
}

// Only synthetic JSON reaches Vite. Never proxy the user's local database or token.
export async function preview() {
  const { url, close } = await sandbox();
  try {
    const files = new Map<string, string>();
    const list = await (await fetch(new URL("api/projects", url))).text();
    files.set("/api/projects", list);
    for (const project of (JSON.parse(list) as ProjectList).projects) {
      const name = `api/projects/${project.id}`;
      files.set(`/${name}`, await (await fetch(new URL(name, url))).text());
    }
    return files;
  } finally {
    await close();
  }
}
