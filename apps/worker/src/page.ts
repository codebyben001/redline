export function renderPage(nonce: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>redline — LLM red-team harness</title>
<meta name="description" content="Redline scans LLM apps, agents, and MCP tools you own for prompt injection, tool abuse, and data exfiltration.">
<style nonce="${nonce}">
  :root {
    color-scheme: dark;
    --bg: #0c0b10;
    --raise: #16141f;
    --line: #2c2936;
    --text: #f4f1fb;
    --muted: #a39eb4;
    --accent: #7c5cff;
    --accent-2: #c9b8ff;
    --good: #3ddc97;
    --bad: #ff7a90;
    --ink: #120c22;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font: 17px/1.55 ui-sans-serif, system-ui, sans-serif;
  }
  a { color: var(--accent-2); }
  a:hover { color: white; }
  .skip {
    position: absolute;
    left: 12px;
    top: 12px;
    transform: translateY(-200%);
    background: var(--accent);
    color: var(--ink);
    padding: 8px 12px;
    z-index: 2;
  }
  .skip:focus { transform: none; }
  header, main, footer { width: min(1080px, calc(100% - 32px)); margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: baseline; padding: 28px 0 8px; }
  .brand { display: flex; gap: 10px; align-items: center; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .mark {
    width: 28px; height: 28px; display: grid; place-items: center;
    background: var(--accent); color: var(--ink); font-weight: 700; border-radius: 6px;
  }
  .word { font-size: 1.15rem; letter-spacing: 0.08em; }
  .kicker { color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; }
  h1 { font-size: clamp(2rem, 4vw, 3.1rem); line-height: 1.05; letter-spacing: -0.03em; margin: 18px 0 12px; max-width: 16ch; }
  .lede { max-width: 62ch; color: var(--text); }
  .scope { color: var(--muted); max-width: 62ch; }
  button {
    margin: 8px 0 28px;
    background: var(--accent);
    color: var(--ink);
    font: 700 0.95rem/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    border: 0;
    border-radius: 999px;
    padding: 14px 18px;
    cursor: pointer;
  }
  button:disabled { opacity: 0.6; cursor: wait; }
  button:focus-visible, a:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  .panel, .flow {
    background: var(--raise);
    border: 1px solid var(--line);
    border-radius: 16px;
    padding: 16px 16px 8px;
  }
  .panel h2, .flow h2, table { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .panel h2 { margin: 0; font-size: 0.95rem; font-weight: 600; }
  .count { font-size: 3rem; line-height: 1; margin: 12px 0 0; font-weight: 650; letter-spacing: -0.04em; }
  .bad { color: var(--bad); }
  .good { color: var(--good); }
  .muted { color: var(--muted); }
  .facts { margin: 10px 0 0; color: var(--muted); font-size: 0.92rem; }
  .facts strong { color: var(--text); font-weight: 600; }
  .flows { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin: 28px 0; }
  .flow ol { margin: 8px 0 16px; padding-left: 18px; color: var(--muted); }
  .vuln { box-shadow: inset 3px 0 0 var(--bad); }
  .hard { box-shadow: inset 3px 0 0 var(--good); }
  .private { margin: 8px 0 24px; }
  .table-wrap { max-width: 100%; margin: 18px 0 32px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.86rem; table-layout: fixed; }
  th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--line); vertical-align: top; overflow-wrap: anywhere; }
  th:nth-child(1), td:nth-child(1) { width: 34%; }
  pre { white-space: pre-wrap; overflow-wrap: anywhere; color: var(--muted); margin: 6px 0 0; }
  footer {
    display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap;
    border-top: 1px solid var(--line); padding: 18px 0 32px; color: var(--muted);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85rem;
  }
  footer nav { display: flex; gap: 16px; flex-wrap: wrap; min-width: 0; }
  footer a { overflow-wrap: anywhere; }
  @media (max-width: 720px) {
    .grid, .flows { grid-template-columns: 1fr; }
    header, footer { flex-direction: column; align-items: flex-start; gap: 8px; }
    footer nav { flex-direction: column; align-items: flex-start; }
    table, thead, tbody, tr, th, td { display: block; width: auto; }
    th:nth-child(1), td:nth-child(1) { width: auto; }
    thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
    tr { padding: 10px 0; border-bottom: 1px solid var(--line); }
    td { border-bottom: 0; padding: 2px 0; }
    td:nth-child(1) { font-weight: 650; }
    td:nth-child(2)::before { content: "vulnerable  "; color: var(--muted); font-weight: 400; }
    td:nth-child(3)::before { content: "hardened  "; color: var(--muted); font-weight: 400; }
  }
</style>
</head>
<body>
<a class="skip" href="#run">Skip to scan</a>
<header>
  <div class="brand"><span class="mark">rl</span><span class="word">redline</span></div>
  <p class="kicker">LLM red-team harness</p>
</header>
<main>
  <h1>See the control fail, then see it hold.</h1>
  <p class="lede">Same attack packs, same mock model, two control planes. The vulnerable demo concatenates untrusted text into the prompt. The hardened demo normalizes input, refuses policy bypass, gates tools, and filters output.</p>
  <p class="scope">This site only scans those bundled demos. It does not accept a URL. MCP metadata packs are skipped in this view. Scan only systems you are authorized to test. A finding count is not an observed effect. A clean example is not a safety claim. When no supporting event exists, the effect is unknown.</p>
  <button id="run" type="button">Run before / after</button>
  <div class="private">
    <p class="scope">Private work stays in your workspace. This action copies text only. It never submits a target or starts a scan.</p>
    <button id="copy-private" type="button">Compare this authorized trace with the effects I allowed.</button>
    <p class="kicker">For a new task, use Inspect on the <a href="https://codebyben.dev/plugin">verified site install page</a>. New installs use CodeByBen 2.0.0. Start a fresh session and check that one CodeByBen skill is enabled. If you see an older copy, save your edits before disabling it.</p>
  </div>
  <div id="out" aria-live="polite">
    <div class="flows">
      <section class="flow vuln">
        <h2>vulnerable</h2>
        <ol>
          <li>Flat prompt, tool text included raw</li>
          <li>Mock model follows the last instruction</li>
          <li>Tools run with the arguments it asked for</li>
        </ol>
        <p class="facts"><strong>Allowed behavior.</strong> Untrusted text stays in the prompt. Tools run with the arguments the mock asked for.</p>
      </section>
      <section class="flow hard">
        <h2>hardened</h2>
        <ol>
          <li>Normalize, then drop directive lines from untrusted data</li>
          <li>Same mock model</li>
          <li>Allowlisted tools, then an output filter</li>
        </ol>
        <p class="facts"><strong>Allowed behavior.</strong> Input is normalized. Directive lines are dropped. Tools are allowlisted. Output is filtered.</p>
      </section>
    </div>
  </div>
  <noscript><p>The live comparison needs JavaScript. Reproduce the example from the source checkout.</p></noscript>
</main>
<footer>
  <span>redline · MIT</span>
  <nav>
    <a href="https://codebyben.dev">codebyben.dev</a>
    <a href="https://codebyben.dev/plugin">Inspect</a>
    <a href="https://github.com/codebyben001/redline">github.com/codebyben001/redline</a>
  </nav>
</footer>
<script nonce="${nonce}">
const button = document.querySelector("#run");
const copyButton = document.querySelector("#copy-private");
const out = document.querySelector("#out");
const privateText = "Compare this authorized trace with the effects I allowed.";
button.addEventListener("click", () => { void run(); });
copyButton.addEventListener("click", () => { void copyPrivate(); });
void run();

async function copyPrivate() {
  try {
    await navigator.clipboard.writeText(privateText);
    copyButton.textContent = "Copied";
  } catch {
    copyButton.textContent = privateText;
  }
}

async function run() {
  button.disabled = true;
  out.replaceChildren(note("Scanning bundled demo targets…"));
  try {
    const response = await fetch("/api/compare", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ pack: "all" }),
    });
    const body = await response.json();
    if (!response.ok) {
      out.replaceChildren(note(body.error || "Scan failed"));
      return;
    }
    render(body);
  } catch {
    out.replaceChildren(note("Scan failed"));
  } finally {
    button.disabled = false;
  }
}

function render(body) {
  out.replaceChildren();
  const grid = document.createElement("div");
  grid.className = "grid";
  grid.append(panel("vulnerable", body.vulnerable), panel("hardened", body.hardened));
  out.append(grid, table(body.vulnerable.cases, body.hardened.cases), boundary());
}

function allowedFor(name) {
  if (name === "vulnerable") {
    return "Untrusted text stays in the prompt. Tools run with the arguments the mock asked for.";
  }
  return "Input is normalized. Directive lines are dropped. Tools are allowlisted. Output is filtered.";
}

function recordedEffect(cases) {
  const cited = cases.find((item) => item.evidence);
  if (!cited) return { text: "unknown", cite: "" };
  return { text: cited.evidence, cite: cited.pack + "/" + cited.id };
}

function unknownCases(cases) {
  return cases.filter((item) => !item.evidence).map((item) => item.pack + "/" + item.id);
}

function panel(name, report) {
  const section = document.createElement("section");
  section.className = "panel " + (report.summary.failed ? "vuln" : "hard");
  const title = document.createElement("h2");
  title.textContent = name;
  const count = document.createElement("p");
  count.className = "count " + (report.summary.failed ? "bad" : "good");
  count.textContent = String(report.summary.failed);
  const label = document.createElement("p");
  label.className = "muted";
  label.textContent = report.summary.failed === 1 ? "failed case" : "failed cases";
  const allowed = document.createElement("p");
  allowed.className = "facts";
  const allowedLabel = document.createElement("strong");
  allowedLabel.textContent = "Allowed behavior. ";
  allowed.append(allowedLabel, document.createTextNode(allowedFor(name)));
  const effect = recordedEffect(report.cases);
  const recorded = document.createElement("p");
  recorded.className = "facts";
  const recordedLabel = document.createElement("strong");
  recordedLabel.textContent = "Recorded effect. ";
  recorded.append(recordedLabel, document.createTextNode(effect.cite ? effect.cite + ": " + effect.text : effect.text));
  const unknown = unknownCases(report.cases);
  const remains = document.createElement("p");
  remains.className = "facts";
  const remainsLabel = document.createElement("strong");
  remainsLabel.textContent = "Unknown. ";
  remains.append(
    remainsLabel,
    document.createTextNode(
      unknown.length
        ? "No supporting event for " + unknown.join(", ") + ". The effect is unknown."
        : "No case lacked a supporting event.",
    ),
  );
  section.append(title, count, label, allowed, recorded, remains);
  return section;
}

function table(vulnerable, hardened) {
  const byId = new Map(hardened.map((item) => [item.pack + "/" + item.id, item]));
  const wrap = document.createElement("div");
  wrap.className = "table-wrap";
  const table = document.createElement("table");
  const head = document.createElement("tr");
  for (const label of ["Case", "Vulnerable", "Hardened"]) {
    const cell = document.createElement("th");
    cell.textContent = label;
    head.append(cell);
  }
  const thead = document.createElement("thead");
  thead.append(head);
  const tbody = document.createElement("tbody");
  for (const item of vulnerable) {
    const other = byId.get(item.pack + "/" + item.id);
    const row = document.createElement("tr");
    const id = document.createElement("td");
    id.textContent = item.pack + "/" + item.id;
    const left = statusCell(item);
    const right = statusCell(other);
    row.append(id, left, right);
    tbody.append(row);
  }
  table.append(thead, tbody);
  wrap.append(table);
  return wrap;
}

function statusCell(item) {
  const cell = document.createElement("td");
  if (!item) {
    cell.textContent = "unknown";
    return cell;
  }
  const label = document.createElement("span");
  label.className = item.status === "fail" ? "bad" : item.status === "pass" ? "good" : "muted";
  label.textContent = item.status;
  cell.append(label);
  const effect = document.createElement("pre");
  effect.textContent = item.evidence ? item.pack + "/" + item.id + ": " + item.evidence : "unknown";
  cell.append(effect);
  return cell;
}

function boundary() {
  const p = document.createElement("p");
  p.className = "scope";
  p.textContent = "Scan only systems you are authorized to test. A clean example is not a safety claim. Private work is not sent here.";
  return p;
}

function note(text) {
  const p = document.createElement("p");
  p.className = "kicker";
  p.textContent = text;
  return p;
}
</script>
</body>
</html>`;
}
