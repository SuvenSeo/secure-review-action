const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const {
  scanFile,
  walkFiles,
  toSarif,
  dedupeAndLimit,
  summaryMarkdown,
  parseChangedLinesFromPatch,
  isCommentableFinding
} = require("../dist/index.js");

test("built-in scanner detects security-significant patterns", () => {
  const findings = [];
  scanFile(path.join("demo", "vulnerable-app", "app.js"), findings);
  const ruleIds = findings.map((finding) => finding.ruleId);
  assert.ok(ruleIds.includes("js.eval"));
  assert.ok(ruleIds.includes("sql.assignment-concat"));
  assert.ok(ruleIds.includes("secret.github-token"));
});

test("walkFiles skips lockfiles and generated folders", () => {
  const files = walkFiles("demo/vulnerable-app");
  assert.ok(files.includes(path.join("demo", "vulnerable-app", "app.js")));
  assert.equal(files.some((file) => file.includes("node_modules")), false);
});

test("SARIF contains result locations", () => {
  const findings = dedupeAndLimit([
    {
      source: "static",
      ruleId: "js.eval",
      title: "Dynamic eval execution",
      severity: "high",
      path: "demo/vulnerable-app/app.js",
      line: 3,
      message: "Avoid eval.",
      confidence: "medium"
    }
  ], 10);
  const sarif = toSarif(findings);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 3);
});

test("summary does not claim complete coverage", () => {
  const summary = summaryMarkdown([]);
  assert.match(summary, /not a replacement for human review/i);
  assert.doesNotMatch(summary, /all vulnerabilities/i);
});

test("PR patch parser returns only added right-side lines", () => {
  const changed = parseChangedLinesFromPatch([
    "@@ -1,4 +1,5 @@",
    " const safe = true;",
    "-const oldValue = 1;",
    "+const token = \"ghp_example\";",
    " const after = true;",
    "+eval(input);"
  ].join("\n"));
  assert.deepEqual([...changed], [2, 4]);
});

test("inline comments are limited to changed lines", () => {
  const changedLinesByFile = new Map([["src/app.js", new Set([7])]]);
  assert.equal(isCommentableFinding({ path: "src/app.js", line: 7 }, changedLinesByFile), true);
  assert.equal(isCommentableFinding({ path: "src/app.js", line: 9 }, changedLinesByFile), false);
  assert.equal(isCommentableFinding({ path: "src/other.js", line: 7 }, changedLinesByFile), false);
});
