import { readFileSync } from "node:fs";
import { ts } from "ts-morph";
import { duplicateObjectProperties } from "./object-properties.mjs";

// Each entry comes from the bounded Python repository index. The parser sees
// source text only, with no project config, imports, plugins, or evaluation.
const { files, functionLineLimit, maxIssues, repair } = JSON.parse(readFileSync(0, "utf8"));
const defects = [];
const longFunctions = [];
let skipped = 0;
let truncated = false;

function record(list, issue) {
  if (list.length < maxIssues) list.push(issue);
  else truncated = true;
}

function parse(file) {
  return ts.createSourceFile(`source${file.suffix}`, file.text, ts.ScriptTarget.Latest, true);
}

function* syntaxNodes(source) {
  const pending = [source];
  while (pending.length) {
    const node = pending.pop();
    yield node;
    ts.forEachChild(node, (child) => { pending.push(child); });
  }
}

function analyze(file, index) {
  const source = parse(file);
  const startLine = (position) => source.getLineAndCharacterOfPosition(position).line + 1;
  const first = source.parseDiagnostics[0];
  if (first) {
    const line = startLine(first.start ?? 0);
    record(defects, {
      index, rule: "JS_SYNTAX", line, end_line: line, diagnostic: first.code,
    });
    return;
  }

  for (const node of syntaxNodes(source)) {
    if (ts.isObjectLiteralExpression(node)) {
      for (const { property, previous, edit } of duplicateObjectProperties(node, source)) {
        const first = source.getLineAndCharacterOfPosition(previous.name.getStart(source));
        const repeated = source.getLineAndCharacterOfPosition(property.name.getStart(source));
        record(defects, {
          index, rule: "JS_DUPLICATE_PROPERTY",
          line: repeated.line + 1,
          column: repeated.character + 1,
          end_line: startLine(property.name.getEnd()),
          previous_line: first.line + 1,
          previous_column: first.character + 1,
          editable: Boolean(edit),
        });
      }
    }
    if (ts.isFunctionLike(node) && node.body) {
      const line = startLine(node.getStart(source));
      const endLine = startLine(node.getEnd());
      const length = endLine - line + 1;
      if (length > functionLineLimit) {
        record(longFunctions, { index, rule: "LONG_FUNCTION", line, end_line: endLine, length });
      }
    }
  }
}

function* duplicateFindings(source) {
  for (const node of syntaxNodes(source)) {
    if (ts.isObjectLiteralExpression(node)) yield* duplicateObjectProperties(node, source);
  }
}

function repairSource(file) {
  const source = parse(file);
  if (source.parseDiagnostics.length) return { text: file.text, count: 0 };
  const findings = Array.from(duplicateFindings(source));
  const edits = findings.flatMap(({ edit }) => edit ? [edit] : []).sort((a, b) => a.start - b.start);
  if (!edits.length) return { text: file.text, count: 0 };

  const retained = [];
  let offset = 0;
  for (const edit of edits) {
    if (edit.start < offset) throw new Error("Overlapping source edits");
    retained.push(file.text.slice(offset, edit.start));
    offset = edit.end;
  }
  retained.push(file.text.slice(offset));
  const text = retained.join("");
  const after = parse({ suffix: file.suffix, text });
  if (after.parseDiagnostics.length || Array.from(duplicateFindings(after)).length !== findings.length - edits.length) {
    throw new Error("Object property edits failed verification");
  }
  return { text, count: edits.length };
}

if (repair) {
  process.stdout.write(JSON.stringify(repairSource(files[0])));
} else {
  for (const [index, file] of files.entries()) {
    try {
      analyze(file, index);
    } catch {
      skipped += 1;
    }
  }
  process.stdout.write(JSON.stringify({ issues: [...defects, ...longFunctions], skipped, truncated }));
}
