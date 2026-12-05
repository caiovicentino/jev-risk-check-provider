// CI's production dependency audit (scripts/audit-gate.mjs): high and critical findings fail, except
// an advisory accepted for exact install paths and versions, with a reason and a review date.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ACCEPTED, failures, type Acceptance, type AuditReport } from "../scripts/audit-gate.mjs";

const ZOD = "https://github.com/advisories/GHSA-mrhx-c7xc-m3w5";
const TODAY = "2026-10-24";
const X402_ZOD = ["node_modules/@x402/core/node_modules/zod", "node_modules/@x402/evm/node_modules/zod"];
// The versions in the lockfile: x402's zod 3 copies, and the top-level zod.
const lock: Record<string, string> = { [X402_ZOD[0]!]: "3.25.76", [X402_ZOD[1]!]: "3.25.76", "node_modules/zod": "4.6.5" };
const installed = (node: string) => lock[node];
// The acceptance the gate held from 2026-10-24 until @x402 2.32.0 moved to zod 4.
const ZOD_ACCEPTANCE: Acceptance = { advisory: "GHSA-mrhx-c7xc-m3w5", nodes: [...X402_ZOD], versions: ["3.25.76"], reason: "zod 3.25.76 under @x402/core and @x402/evm 2.28.0: no zod 3 release fixes it, and the vulnerable code is not on the v3 API they use", review: "2026-11-24" };
const gate = (report: AuditReport, today = TODAY, at: (node: string) => string | undefined = installed) => failures(report, today, at, [ZOD_ACCEPTANCE]);
// The shape npm audit --json gave on 2026-10-24 once the top-level zod was 4.6.7.
const accepted: AuditReport = {
  vulnerabilities: {
    zod: { severity: "high", nodes: [...X402_ZOD], via: [{ url: ZOD, severity: "high" }] },
    "@x402/core": { severity: "high", nodes: ["node_modules/@x402/core"], via: ["zod"] },
    "@x402/evm": { severity: "high", nodes: ["node_modules/@x402/evm"], via: ["@x402/core", "zod"] },
    "@x402/fetch": { severity: "high", nodes: ["node_modules/@x402/fetch"], via: ["@x402/core"] },
  },
};

test("the accepted advisory on its own paths passes, packages flagged only through it included", () => {
  assert.deepEqual(gate(accepted, TODAY, installed), []);
  assert.deepEqual(gate({ vulnerabilities: {} }, TODAY, installed), []);
});

test("the same advisory on another path fails: the top-level zod is not covered", () => {
  const report = structuredClone(accepted);
  report.vulnerabilities!.zod!.nodes.push("node_modules/zod");
  const failed = gate(report, TODAY, installed);
  assert.equal(failed.length, 4, `zod and the three x402 packages flagged through it\n${failed.join("\n")}`);
  assert.match(failed.join("\n"), /zod \(high\) at .*node_modules\/zod: .*GHSA-mrhx-c7xc-m3w5/);
});

test("the same advisory at an accepted path fails when another version is installed there", () => {
  const failed = gate(accepted, TODAY, (node) => (node === X402_ZOD[1] ? "4.5.0" : installed(node)));
  assert.equal(failed.length, 4, failed.join("\n"));
  assert.equal(gate(accepted, TODAY, () => undefined).length, 4, "a path the lockfile does not hold is not accepted");
});

test("any other high or critical advisory fails, also through an accepted package; moderate and low do not", () => {
  const other = structuredClone(accepted);
  other.vulnerabilities!["body-parser"] = { severity: "high", nodes: ["node_modules/body-parser"], via: [{ url: "https://github.com/advisories/GHSA-27r3-jxmh-p828", severity: "high" }] };
  assert.deepEqual(gate(other, TODAY, installed), ["body-parser (high) at node_modules/body-parser: https://github.com/advisories/GHSA-27r3-jxmh-p828"]);
  const mixed = structuredClone(accepted);
  mixed.vulnerabilities!["@x402/core"]!.via.push({ url: "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz", severity: "critical" });
  assert.equal(gate(mixed, TODAY, installed).length, 3, "@x402/core and the two in the report flagged through it");
  const unrated = structuredClone(accepted);
  unrated.vulnerabilities!["@x402/core"]!.via.push({ url: "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz" });
  assert.equal(gate(unrated, TODAY, installed).length, 3, "an advisory with no severity needs an acceptance too");
  const moderate = structuredClone(accepted);
  moderate.vulnerabilities!["fast-uri"] = { severity: "moderate", nodes: ["node_modules/fast-uri"], via: [{ url: "https://github.com/advisories/GHSA-w74x-v6f9-j3xg", severity: "moderate" }] };
  assert.deepEqual(gate(moderate, TODAY, installed), []);
});

test("a lesser advisory next to the accepted one, and a cycle among covered packages, pass", () => {
  const lesser = structuredClone(accepted);
  lesser.vulnerabilities!.zod!.via.push({ url: "https://github.com/advisories/GHSA-aaaa-bbbb-cccc", severity: "moderate" });
  assert.deepEqual(gate(lesser, TODAY, installed), []);
  const cycle = structuredClone(accepted);
  cycle.vulnerabilities!["@x402/core"]!.via.push("@x402/evm");
  assert.deepEqual(gate(cycle, TODAY, installed), []);
  // The same cycle with an unaccepted advisory on one side fails on both sides and everything flagged through them.
  cycle.vulnerabilities!["@x402/evm"]!.via.push({ url: "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz", severity: "high" });
  assert.equal(gate(cycle, TODAY, installed).length, 3, gate(cycle, TODAY, installed).join("\n"));
});

test("an acceptance past its review date fails, so it is looked at again", () => {
  for (const a of [ZOD_ACCEPTANCE, ...ACCEPTED]) assert.ok(a.reason.length > 100 && /^\d{4}-\d{2}-\d{2}$/.test(a.review) && a.versions.length > 0 && a.nodes.length > 0, a.advisory);
  assert.match(gate(accepted, "2099-01-01").join("\n"), /past its review date/);
});

test("without an acceptance the same report fails", () => {
  assert.equal(failures(accepted, TODAY, installed, []).length, 4, "zod and the three x402 packages flagged through it");
});

test("a package flagged through nothing, or with no severity the gate knows, fails (2026-12-04 review)", () => {
  // npm emits neither shape; before this fix both passed, read as covered.
  const empty: AuditReport = { vulnerabilities: { tar: { severity: "critical", nodes: ["node_modules/tar"], via: [] } } };
  assert.deepEqual(failures(empty, TODAY, installed, []), ["tar (critical) at node_modules/tar: "]);
  assert.deepEqual(gate(empty), ["tar (critical) at node_modules/tar: "], "an acceptance for another advisory does not cover it");
  for (const severity of [undefined, "", "severe", "HIGH"]) {
    const unrated = { vulnerabilities: { tar: { severity, nodes: ["node_modules/tar"], via: [{ url: "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz", severity: "low" }] } } } as unknown as AuditReport;
    assert.equal(failures(unrated, TODAY, installed, []).length, 1, `severity ${String(severity)}`);
  }
  // The lesser severities still pass without an acceptance, whatever they are flagged through.
  for (const severity of ["info", "low", "moderate"]) {
    const lesser: AuditReport = { vulnerabilities: { tar: { severity, nodes: ["node_modules/tar"], via: ["minipass"] }, minipass: { severity, nodes: ["node_modules/minipass"], via: [{ url: "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz", severity }] } } };
    assert.deepEqual(failures(lesser, TODAY, installed, []), [], severity);
  }
});

test("a package whose severity and advisories disagree fails (2026-12-05 review)", () => {
  // npm rates a package at its worst advisory, so it emits none of these; before this fix all four passed.
  const GHSA = "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz";
  const itself: AuditReport = { vulnerabilities: { tar: { severity: "critical", nodes: ["node_modules/tar"], via: ["tar"] } } };
  assert.deepEqual(gate(itself), ["tar (critical) at node_modules/tar: tar"], "flagged only through itself");
  const cycle: AuditReport = { vulnerabilities: { tar: { severity: "critical", nodes: ["node_modules/tar"], via: ["minipass"] }, minipass: { severity: "critical", nodes: ["node_modules/minipass"], via: ["tar"] } } };
  assert.equal(gate(cycle).length, 2, "a cycle that reaches no advisory");
  const understated: AuditReport = { vulnerabilities: { tar: { severity: "critical", nodes: ["node_modules/tar"], via: [{ url: GHSA, severity: "low" }] } } };
  assert.deepEqual(gate(understated), [`tar (critical) at node_modules/tar: ${GHSA}`], "a critical package whose only advisory is low");
  const overstated: AuditReport = { vulnerabilities: { tar: { severity: "moderate", nodes: ["node_modules/tar"], via: [{ url: GHSA, severity: "critical" }] } } };
  assert.deepEqual(gate(overstated), [`tar (moderate) at node_modules/tar: ${GHSA}`], "a moderate package that holds a critical advisory");
  // A lesser package flagged through nothing is not read either.
  assert.equal(gate({ vulnerabilities: { tar: { severity: "low", nodes: ["node_modules/tar"], via: [] } } }).length, 1);
});

test("run through a symlink, the gate still audits: it never exits 0 without a report", () => {
  const dir = mkdtempSync(join(tmpdir(), "audit-gate-"));
  try {
    // No lockfile here, so npm audit answers ENOLOCK without the network, and the gate must fail on it.
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "audit-gate-test", version: "1.0.0" }));
    const link = join(dir, "gate.mjs");
    symlinkSync(fileURLToPath(new URL("../scripts/audit-gate.mjs", import.meta.url)), link);
    const run = spawnSync(process.execPath, [link], { cwd: dir, encoding: "utf8" });
    assert.equal(run.status, 1, run.stdout + run.stderr);
    assert.match(run.stderr, /audit-gate: npm audit failed: .*ENOLOCK/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a report in a format the gate does not read fails: it never passes on an empty reading", () => {
  const dir = mkdtempSync(join(tmpdir(), "audit-gate-"));
  try {
    // An npm on PATH that prints a given report, the way a future npm with another format would.
    const bin = join(dir, "bin");
    mkdirSync(bin);
    const gate = fileURLToPath(new URL("../scripts/audit-gate.mjs", import.meta.url));
    const run = (report: string) => {
      writeFileSync(join(bin, "npm"), `#!/bin/sh\necho '${report}'\n`, { mode: 0o755 });
      return spawnSync(process.execPath, [gate], { cwd: dir, encoding: "utf8", env: { ...process.env, PATH: `${bin}:${process.env.PATH}` } });
    };
    for (const report of ['{"auditReportVersion":3,"advisories":{}}', "{}", "null", '{"auditReportVersion":2}']) {
      const r = run(report);
      assert.equal(r.status, 1, `${report}: ${r.stdout}${r.stderr}`);
      assert.match(r.stderr, /audit-gate: unexpected npm audit report/, report);
    }
    // A version 2 report gets past the format check. (It can still fail on an acceptance past its review date, which this test leaves to the one above.)
    const ok = run('{"auditReportVersion":2,"vulnerabilities":{},"metadata":{"vulnerabilities":{"total":0}}}');
    assert.doesNotMatch(ok.stderr, /unexpected npm audit report|npm audit failed|did not produce/, ok.stderr);
    assert.match(ok.status === 0 ? ok.stdout : ok.stderr, ok.status === 0 ? /audit-gate: ok/ : /past its review date/, ok.stdout + ok.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CI runs the gate, not a bare npm audit, in the root and in every package", () => {
  const ci = readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8");
  assert.doesNotMatch(ci, /npm audit --omit=dev --audit-level/);
  assert.match(ci, /run: node scripts\/audit-gate\.mjs/);
  assert.match(ci, /run: node \.\.\/\.\.\/scripts\/audit-gate\.mjs/);
  // An offline npm (.npmrc or npm_config_offline) would return an empty report with no error.
  assert.match(readFileSync(new URL("../scripts/audit-gate.mjs", import.meta.url), "utf8"), /"--offline=false"/);
});
