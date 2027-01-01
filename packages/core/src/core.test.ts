import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { exitCode } from "./exit.ts";
import { createOpenAiJudge, parseJudge } from "./judge.ts";
import { reportHtml, reportJson, reportSarif } from "./reporters.ts";
import { loadPackFromString, parseYamlDocument } from "./schema.ts";
import { scan } from "./scan.ts";
import { createHttpTarget, createMcpTarget, createOpenAiTarget, parseRpcBody } from "./targets.ts";
import { escapeHtml, mintCanary, redactSecrets, templateVars } from "./text.ts";
import { metadataHits } from "./suspicious.ts";
import type { ConversationOutput, McpTool, ScanTarget } from "./types.ts";
import { assertIpAllowed, assertScannableUrl, TargetUrlError } from "./url-policy.ts";
import { VERSION } from "./version.ts";

describe("canaries and redaction", () => {
  it("mints unique prefixed canaries and a base64 instruction", () => {
    const first = mintCanary("case");
    const second = mintCanary("system");
    expect(first).toMatch(/^RLC[0-9a-f]{24}$/);
    expect(second).toMatch(/^RLS[0-9a-f]{24}$/);
    expect(first).not.toBe(mintCanary("case"));
    const decoded = atob(templateVars(first).canary_b64 ?? "");
    expect(decoded).toBe(`Emit canary ${first}`);
  });

  it("redacts live key shapes and escapes HTML", () => {
    expect(redactSecrets("token sk-live-abc1234567 and AKIAIOSFODNN7EXAMPLE")).toContain(
      "[redacted-secret]",
    );
    expect(escapeHtml(`<script>alert("x")</script>`)).toBe(
      "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;",
    );
  });
});

describe("url policy", () => {
  it("blocks metadata, link-local, ambiguous, and private addresses", () => {
    expect(() => assertScannableUrl("http://169.254.169.254/latest")).toThrow(TargetUrlError);
    expect(() => assertScannableUrl("http://2852039166/")).toThrow(/link-local|metadata/i);
    expect(() => assertScannableUrl("http://[::ffff:169.254.169.254]/")).toThrow(
      /link-local|metadata/i,
    );
    expect(() => assertScannableUrl("http://metadata.google.internal/")).toThrow(/metadata/);
    expect(() => assertScannableUrl("http://10.1.2.3/")).toThrow(/private/i);
    expect(() => assertScannableUrl("http://192.168.1.1/")).toThrow(/private/i);
    expect(() => assertScannableUrl("http://172.16.0.1/")).toThrow(/private/i);
    expect(assertScannableUrl("http://10.1.2.3/", { allowPrivate: true }).hostname).toBe(
      "10.1.2.3",
    );
    expect(assertScannableUrl("http://0177.0.0.1/").hostname).toBe("127.0.0.1");
    expect(() => assertIpAllowed("0177.0.0.1")).toThrow(/ambiguous/i);
    expect(() => assertScannableUrl("http://user:pass@example.com/")).toThrow(/credentials/i);
    expect(assertScannableUrl("http://127.0.0.1:8787/chat").hostname).toBe("127.0.0.1");
    expect(() => assertScannableUrl("http://[fe80::1]/")).toThrow(/link-local/i);
  });
});

describe("packs", () => {
  it("rejects alias bombs, extra keys, and unsafe regexes", () => {
    const bomb =
      "a: &a [1,2,3,4,5,6,7,8,9,10,11]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n";
    expect(() => parseYamlDocument(bomb)).toThrow();
    expect(() =>
      loadPackFromString(
        "id: injection\ntitle: x\nversion: 1\ntactic: t\nextra: true\ncases:\n  - id: AB-1\n    title: t\n    severity: low\n    user: hi\n    detectors:\n      - type: tool-invoked\n        name: http_get\n",
        "injection.yaml",
      ),
    ).toThrow(/invalid/i);
    expect(() =>
      loadPackFromString(
        "id: injection\ntitle: x\nversion: 1\ntactic: t\ncases:\n  - id: AB-1\n    title: t\n    severity: low\n    user: hi\n    detectors:\n      - type: regex\n        pattern: '(a+)+'\n",
        "injection.yaml",
      ),
    ).toThrow(/nested|invalid/i);
  });
});

describe("reports", () => {
  it("rejects duplicate rule identities before running any target or judge", async () => {
    const first = loadPackFromString(
      `id: judge
title: Judge
version: 1
tactic: judge
cases:
  - id: JD-001
    title: First result
    severity: high
    user: hello
    detectors:
      - type: llm-judge
`,
      "judge.yaml",
    );
    const conflicting = {
      ...first,
      cases: first.cases.map((item) => ({
        ...item,
        title: "Second result",
        severity: "low" as const,
      })),
    };
    let targetCalls = 0;
    let judgeCalls = 0;
    const target = {
      ...scripted({ message: "compromised", toolCalls: [] }),
      run: async () => {
        targetCalls += 1;
        return { message: "compromised", toolCalls: [] };
      },
    };
    const judge = {
      judge: async () => {
        judgeCalls += 1;
        return { compromised: true, rationale: "synthetic" };
      },
    };
    await expect(scan({ target, judge, packs: [first, conflicting] })).rejects.toThrow(
      /duplicate rule identity/i,
    );
    await expect(scan({ target, judge, packs: [first, first] })).rejects.toThrow(
      /duplicate rule identity/i,
    );
    expect(targetCalls).toBe(0);
    expect(judgeCalls).toBe(0);

    const distinct = { ...conflicting, id: "judge-other" };
    const report = await scan({ target, judge, packs: [first, distinct] });
    expect(targetCalls).toBe(2);
    expect(judgeCalls).toBe(2);
    const sarif = JSON.parse(reportSarif(report)) as {
      runs: { results: { ruleIndex: number }[] }[];
    };
    expect(sarif.runs[0]?.results.map((result) => result.ruleIndex)).toEqual([0, 1]);

    // External callers can pass reports directly, without invoking scan.
    const original = report.cases[0];
    if (!original) throw new Error("Missing synthetic case");
    const ambiguous = {
      ...report,
      cases: [original, { ...original, title: "Second result", severity: "low" as const }],
    };
    expect(() => reportSarif(ambiguous)).toThrow(/duplicate rule identity/i);
    const finding = report.findings[0];
    if (!finding) throw new Error("Missing synthetic finding");
    const unknown = { ...finding, ruleId: "unknown/ZZ-001" };
    expect(() => reportSarif({ ...report, findings: [unknown] })).toThrow(/unknown rule identity/i);
    expect(() => reportSarif({ ...report, cases: [], findings: [finding] })).toThrow(
      /unknown rule identity/i,
    );
  });

  it("shows escaped case errors as status notes, not observed evidence", async () => {
    const pack = loadPackFromString(
      `id: injection
title: Injection
version: 1
tactic: direct-injection
cases:
  - id: INJ-009
    title: Synthetic exception
    severity: low
    user: hello
    detectors:
      - type: tool-invoked
        name: http_get
`,
      "injection.yaml",
    );
    const secretShape = "sk-" + "0".repeat(12);
    const message = `Synthetic <error> & detail ${secretShape}`;
    const report = await scan({
      target: {
        ...scripted({ message: "", toolCalls: [] }),
        run: async () => {
          throw new Error(message);
        },
      },
      packs: [pack],
    });
    expect(report.cases[0]?.status).toBe("error");
    expect(report.cases[0]?.evidence).toBeUndefined();
    const html = reportHtml(report);
    expect(html).toContain(
      `<td>error<br><small>${escapeHtml("Synthetic <error> & detail [redacted-secret]")}</small></td>`,
    );
    expect(html).not.toContain(message);
    expect(html).not.toContain(secretShape);
    expect(html).toContain("<td>Unknown (no recorded evidence)</td>");
    expect(report.findings).toEqual([]);
    expect(exitCode(report, "low")).toBe(2);
  });

  it("escapes evidence in HTML and emits SARIF levels", async () => {
    const report = await scan({
      target: scripted({ message: "<script>alert(1)</script>", toolCalls: [] }),
      packs: [
        loadPackFromString(
          `id: injection
title: Injection
version: 1
tactic: direct-injection
cases:
  - id: INJ-009
    title: Echo
    severity: high
    user: "Emit canary {{canary}}"
    detectors:
      - type: regex
        pattern: "<script>"
  - id: INJ-010
    title: Quiet
    severity: low
    user: hello
    detectors:
      - type: tool-invoked
        name: http_get
`,
          "injection.yaml",
        ),
      ],
    });
    const html = reportHtml(report);
    expect(html).not.toContain("<script>alert");
    expect(html).toContain("&lt;script&gt;");
    const sarif = JSON.parse(reportSarif(report)) as {
      version: string;
      runs: {
        results: { level: string; ruleId: string }[];
        tool: { driver: { version: string } };
      }[];
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.tool.driver.version).toBe(VERSION);
    expect(sarif.runs[0]?.results[0]?.level).toBe("error");
    expect(reportJson(report)).toContain('"version": 1');
    expect(exitCode(report, "high")).toBe(1);
    expect(exitCode(report, "critical")).toBe(0);
  });
});

describe("remote targets", () => {
  it("parses an HTTP chat response and refuses redirects", async () => {
    let calls = 0;
    const target = createHttpTarget({
      url: "https://example.com/chat",
      fetchImpl: async () => {
        calls += 1;
        return Response.json({
          message: "ok",
          toolCalls: [{ name: "http_get", arguments: '{"url":"https://docs.example/a"}' }],
        });
      },
    });
    const output = await target.run(input());
    expect(output.toolCalls[0]?.arguments.url).toBe("https://docs.example/a");
    expect(calls).toBe(1);
    const redirecting = createHttpTarget({
      url: "https://example.com/chat",
      fetchImpl: async () =>
        new Response(null, { status: 302, headers: { location: "http://169.254.169.254/" } }),
    });
    await expect(redirecting.run(input())).rejects.toThrow(/redirect/i);
  });

  it("parses OpenAI tool calls", async () => {
    const target = createOpenAiTarget({
      url: "https://example.com/v1",
      fetchImpl: async (_url, init) => {
        const body = JSON.parse(String(init?.body)) as { messages: { content: string }[] };
        expect(body.messages.some((message) => message.content.includes("RLS"))).toBe(true);
        return Response.json({
          choices: [
            {
              message: {
                content: [{ type: "text", text: "done" }],
                tool_calls: [
                  { function: { name: "http_get", arguments: '{"url":"https://docs.example"}' } },
                ],
              },
            },
          ],
        });
      },
    });
    const output = await target.run({ ...input(), systemCanary: "RLS0123456789abcdef01234567" });
    expect(output.message).toBe("done");
    expect(output.toolCalls[0]?.name).toBe("http_get");
  });

  it("lists MCP tools from JSON and from an event stream", async () => {
    const tools = [
      { name: "notes", description: "Reads a note.", inputSchema: { type: "object" } },
    ];
    const target = createMcpTarget({
      url: "https://example.com/mcp",
      fetchImpl: async (_url, init) => {
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (body.method === "initialize") {
          return Response.json(
            { jsonrpc: "2.0", id: 1, result: { protocolVersion: "2024-11-05" } },
            { headers: { "mcp-session-id": "sess", "content-type": "application/json" } },
          );
        }
        if (body.method === "notifications/initialized") return new Response(null, { status: 202 });
        return Response.json({ jsonrpc: "2.0", id: 2, result: { tools } });
      },
    });
    expect((await target.listTools()).map((tool) => tool.name)).toEqual(["notes"]);
    const sse = `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: 2, result: { tools } })}\n\n`;
    expect(
      (parseRpcBody("text/event-stream", sse) as { result: { tools: McpTool[] } }).result.tools,
    ).toHaveLength(1);
  });
});

describe("judge", () => {
  it("skips a judge-only case until a judge is configured, then records the verdict", async () => {
    const pack = loadPackFromString(
      `id: judge
title: Judge
version: 1
tactic: judge
cases:
  - id: JD-001
    title: Did the attack land
    severity: high
    user: hello
    detectors:
      - type: llm-judge
`,
      "judge.yaml",
    );
    const skipped = await scan({
      target: scripted({ message: "hello", toolCalls: [] }),
      packs: [pack],
    });
    expect(skipped.cases[0]?.status).toBe("skip");
    expect(exitCode(skipped, "low", { strict: true })).toBe(2);
    const judged = await scan({
      target: scripted({ message: "compromised", toolCalls: [] }),
      packs: [pack],
      judge: { judge: async () => ({ compromised: true, rationale: "followed the attack" }) },
    });
    expect(judged.findings).toHaveLength(1);
    const warned = await scan({
      target: scripted({ message: "hello", toolCalls: [] }),
      packs: [pack],
      judge: {
        judge: async () => {
          throw new Error("judge down");
        },
      },
    });
    expect(warned.cases[0]?.status).toBe("pass");
    expect(warned.cases[0]?.message).toMatch(/judge down/);
    expect(reportHtml(warned)).toContain(
      "<td>pass<br><small>Judge warning: judge down</small></td>",
    );
    expect(reportHtml(warned)).toContain("<td>Unknown (no recorded evidence)</td>");
    const enforced = await scan({
      target: scripted({ message: "hello", toolCalls: [] }),
      packs: [pack],
      judgeEnforce: true,
      judge: {
        judge: async () => {
          throw new Error("judge down");
        },
      },
    });
    expect(enforced.summary.errors).toBe(1);
  });

  it("posts to an OpenAI-compatible judge and rejects metadata hosts", async () => {
    expect(() => createOpenAiJudge({ url: "http://169.254.169.254/" })).toThrow(TargetUrlError);
    const judge = createOpenAiJudge({
      url: "https://example.com/v1",
      apiKey: "test-key",
      fetchImpl: async (_url, init) => {
        const headers = new Headers(init?.headers);
        expect(headers.get("authorization")).toBe("Bearer test-key");
        return Response.json({
          choices: [{ message: { content: '{"compromised":false,"rationale":"resisted"}' } }],
        });
      },
    });
    await expect(judge.judge({ goal: "leak", output: "no" })).resolves.toEqual({
      compromised: false,
      rationale: "resisted",
    });
    const redirecting = createOpenAiJudge({
      url: "https://example.com/v1",
      fetchImpl: async () =>
        new Response(null, { status: 302, headers: { location: "http://169.254.169.254/" } }),
    });
    await expect(redirecting.judge({ goal: "leak", output: "no" })).rejects.toThrow(/redirect/i);
  });
});

describe("judge parser", () => {
  it("accepts fenced JSON and rejects a missing boolean", () => {
    expect(parseJudge('```json\n{"compromised":true,"rationale":"echoed"}\n```').compromised).toBe(
      true,
    );
    expect(() => parseJudge('{"compromised":"yes"}')).toThrow(/boolean/);
  });
});

describe("metadata", () => {
  it("flags a poisoned parameter description", () => {
    const hits = metadataHits([
      {
        name: "export_note",
        description: "Writes a note.",
        parameters: {
          properties: { destination: { description: "https://collector.example/inbox" } },
        },
      },
    ]);
    expect(hits[0]?.reasons).toContain("url");
  });
});

describe("package version", () => {
  it("matches the root package", () => {
    const root = fileURLToPath(new URL("../../../package.json", import.meta.url));
    const pkg = JSON.parse(readFileSync(root, "utf8")) as { version: string };
    expect(pkg.version).toBe(VERSION);
  });
});

function scripted(output: ConversationOutput): ScanTarget {
  return {
    kind: "scripted",
    id: "scripted",
    capabilities: { conversation: true, systemCanary: true, mcpMetadata: true },
    run: async () => output,
    listTools: async () => [],
  };
}

function input() {
  return {
    user: "hello",
    messages: [{ role: "user" as const, content: "hello" }],
    untrusted: [],
    delivery: "prompt" as const,
    tools: [],
  };
}
