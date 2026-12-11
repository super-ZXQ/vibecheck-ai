import { readFileSync } from "node:fs";
import { ts } from "ts-morph";

// Each entry comes from the bounded Python repository index. The parser sees
// source text only, with no project config, imports, plugins, or evaluation.
const { files, functionLineLimit, maxIssues } = JSON.parse(readFileSync(0, "utf8"));
const defects = [];
const longFunctions = [];
let skipped = 0;
let truncated = false;

function record(list, issue) {
  if (list.length < maxIssues) list.push(issue);
  else truncated = true;
}

function analyze(file, index) {
  const source = ts.createSourceFile(`source${file.suffix}`, file.text, ts.ScriptTarget.Latest, true);
  const startLine = (position) => source.getLineAndCharacterOfPosition(position).line + 1;
  const first = source.parseDiagnostics[0];
  if (first) {
    const line = startLine(first.start ?? 0);
    record(defects, {
      index, rule: "JS_SYNTAX", line, end_line: line, diagnostic: first.code,
    });
    return;
  }

  const pending = [source];
  while (pending.length) {
    const node = pending.pop();
    if (ts.isFunctionLike(node) && node.body) {
      const line = startLine(node.getStart(source));
      const endLine = startLine(node.getEnd());
      const length = endLine - line + 1;
      if (length > functionLineLimit) {
        record(longFunctions, { index, rule: "LONG_FUNCTION", line, end_line: endLine, length });
      }
    }
    ts.forEachChild(node, (child) => { pending.push(child); });
  }
}

for (const [index, file] of files.entries()) {
  try {
    analyze(file, index);
  } catch {
    skipped += 1;
  }
}

process.stdout.write(JSON.stringify({ issues: [...defects, ...longFunctions], skipped, truncated }));
