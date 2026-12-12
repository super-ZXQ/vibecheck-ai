import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";

const checker = fileURLToPath(new URL("../source-checks.mjs", import.meta.url));

function run(files, options = {}) {
  return JSON.parse(execFileSync(process.execPath, [checker], {
    input: JSON.stringify({ files, functionLineLimit: 100, maxIssues: 100, ...options }),
    encoding: "utf8",
    timeout: 10_000,
  }));
}

test("locates known JavaScript and TypeScript duplicates and skips language constructs with distinct meaning", () => {
  const positives = [
    [".js", 'const x = {\n  "retries": 2,\n  retries: 0\n};', 3, 2, false],
    [".ts", 'const x = {\n  [0xAn]: true,\n  10: false\n};', 3, 2, false],
    [".js", 'const x = {\n  [-0]: 0,\n  "0": 1\n};', 3, 2, false],
    [".ts", 'const x = {\n  [null]: 1,\n  "null": 2\n};', 3, 2, false],
    [".js", 'const x = {\n  count: 1,\n  "\\u0063ount": 2\n};', 3, 2, false],
    [".ts", 'const x = {\n get total() { return 0; },\n set total(v) {},\n get total() { return 1; }\n};', 4, 2, false],
    [".ts", 'const x = {\n get total() { return 0; },\n total: 1\n};', 3, 2, false],
    [".js", 'const x = {\n ["__proto__"]: 0,\n ["__proto__"]: 1\n};', 3, 2, false],
    [".js", 'const x = {\n __proto__: null,\n "__proto__": null\n};', 3, 2, false],
    [".tsx", 'const x = <Widget configuration={{\n title: "front",\n title: "front"\n}} />;', 3, 2, true],
    [".js", '({ config: nested = {\n  count: 1,\n  count: 2\n} } = input);', 3, 2, false],
    [".ts", 'const x = {\n [`count`]: 1,\n count: 2\n} satisfies Record<string, number>;', 3, 2, false],
  ];
  const controls = [
    [".js", "const x = { get total() { return 0; }, set total(v) {} };"],
    [".js", "const x = { __proto__: null, ['__proto__']: null };"],
    [".js", "const x = { [first()]: 0, [second()]: 1 };"],
    [".js", "const x = { ...defaults, count: 0 };"],
    [".ts", "const { key: a, key: b } = source;"],
    [".js", "({ key: a, key: b } = source);"],
    [".js", "for ({ key: a, key: b } of source) {}"],
    [".js", "([{ key: a, key: b }] = source);"],
    [".js", "const result = [{ key: 1 }, { key: 2 }];"],
    [".js", "const result = { ['nan']: 1, [NaN]: 2 };"],
    [".js", "const result = { key: 1, other: { key: 2 } };"],
    [".ts", 'const x = { "0": 1, ["00"]: 2 };'],
  ];
  const result = run([...positives, ...controls].map(([suffix, text]) => ({ suffix, text })));
  assert.equal(result.skipped, 0);
  assert.equal(result.truncated, false);
  assert.deepEqual(
    result.issues.map(({ index, rule, line, previous_line, editable }) => [index, rule, line, previous_line, editable]),
    positives.map(([, , line, previous, editable], index) => [index, "JS_DUPLICATE_PROPERTY", line, previous, editable]),
  );
});

test("removes only a repeated adjacent literal and preserves own keys and descriptors", () => {
  const text = "const result = { emoji: '😺', count: 2,\r\n  count: 2,\r\n  count: 2,\r\n  mode: null }; // keep\r\n";
  const result = run([{ suffix: ".js", text }], { repair: true });
  assert.equal(result.count, 2);
  assert.equal(result.text, "const result = { emoji: '😺', count: 2,\r\n  mode: null }; // keep\r\n");
  const descriptors = source => runInNewContext(
    source + "\nJSON.stringify(Object.getOwnPropertyDescriptors(result))",
  );
  assert.equal(descriptors(result.text), descriptors(text));
  assert.deepEqual(run([{ suffix: ".js", text: result.text }], { repair: true }), { text: result.text, count: 0 });
});

test("leaves ambiguous values, comments, computed names and intervening spreads for review", () => {
  for (const text of [
    "const x = { count: 1, count: 2 };",
    "const x = { count: read(), count: read() };",
    "const x = { count: 1, // keep the preference\n count: 1 };",
    "const x = { count: 1, count: /* keep explanatory note */ 1 };",
    'const x = { ["count"]: 1, ["count"]: 1 };',
    "const x = { count: 1, ...overrides, count: 1 };",
    "const x = { __proto__: null, __proto__: null };",
  ]) {
    const files = [{ suffix: ".js", text }];
    assert.equal(run(files).issues.length, 1, text);
    assert.deepEqual(run(files, { repair: true }), { text, count: 0 }, text);
  }
});
