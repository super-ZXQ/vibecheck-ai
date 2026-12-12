import { ts } from "ts-morph";

const primitiveKeywords = new Map([
  [ts.SyntaxKind.TrueKeyword, "true"],
  [ts.SyntaxKind.FalseKeyword, "false"],
  [ts.SyntaxKind.NullKeyword, "null"],
]);

function integerValue(literal) {
  return BigInt(literal.text.slice(0, -1));
}

function computedKey(expression) {
  const literal = ts.skipParentheses(expression);
  if (ts.isStringLiteralLike(literal) || ts.isNumericLiteral(literal)) return literal.text;
  if (ts.isBigIntLiteral(literal)) return String(integerValue(literal));
  if (ts.isPrefixUnaryExpression(literal)) {
    const sign = literal.operator;
    const operand = ts.skipParentheses(literal.operand);
    if (ts.isNumericLiteral(operand)) {
      if (sign === ts.SyntaxKind.PlusToken) return String(Number(operand.text));
      if (sign === ts.SyntaxKind.MinusToken) return String(-Number(operand.text));
    }
    if (ts.isBigIntLiteral(operand) && sign === ts.SyntaxKind.MinusToken) {
      return String(-integerValue(operand));
    }
  }
  return primitiveKeywords.get(literal.kind);
}

function propertyKey(name) {
  if (ts.isComputedPropertyName(name)) return computedKey(name.expression);
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name)) return name.text;
  return undefined;
}

function slotFor(property) {
  if (ts.isGetAccessorDeclaration(property)) return "get";
  if (ts.isSetAccessorDeclaration(property)) return "set";
  return "value";
}

function primitiveValue(node) {
  return ts.isStringLiteralLike(node) || ts.isNumericLiteral(node) || ts.isBigIntLiteral(node)
    || primitiveKeywords.has(node.kind);
}

function redundantPropertyEdit(source, previous, current, adjacent) {
  if (previous !== adjacent || !ts.isPropertyAssignment(previous) || !ts.isPropertyAssignment(current)) return;
  if (ts.isComputedPropertyName(previous.name) || ts.isComputedPropertyName(current.name)) return;

  // Keep the first insertion position. A repeat separated by another
  // property or spread can have different evaluation or descriptor effects.
  if (previous.name.getText(source) !== current.name.getText(source)
    || !primitiveValue(previous.initializer) || !primitiveValue(current.initializer)
    || previous.initializer.getText(source) !== current.initializer.getText(source)) return;

  const start = previous.getEnd();
  const separator = source.text.slice(start, current.getStart(source));
  const colon = source.text.slice(current.name.getEnd(), current.initializer.getStart(source));
  if (/^\s*,\s*$/u.test(separator) && /^\s*:\s*$/u.test(colon)) {
    return { start, end: current.getEnd() };
  }
}

export function* duplicateObjectProperties(object, source) {
  if (ts.isAssignmentTarget(object)) return;

  const seen = new Map();
  let prototype;
  for (const [index, property] of object.properties.entries()) {
    if (!property.name) continue;
    const key = propertyKey(property.name);
    if (key === undefined) continue;

    // A colon-form __proto__ sets the prototype. It never replaces an own
    // property created by a method, shorthand or computed name.
    if (key === "__proto__" && ts.isPropertyAssignment(property) && !ts.isComputedPropertyName(property.name)) {
      if (prototype) yield { property, previous: prototype };
      prototype = property;
      continue;
    }

    const slot = slotFor(property);
    const descriptor = seen.get(key);
    const previous = slot === "value"
      ? descriptor?.value ?? descriptor?.get ?? descriptor?.set
      : descriptor?.value ?? descriptor?.[slot];
    if (previous) {
      yield { property, previous, edit: redundantPropertyEdit(source, previous, property, object.properties[index - 1]) };
    }
    seen.set(key, slot === "value" || descriptor?.value
      ? { [slot]: property }
      : { ...descriptor, [slot]: property });
  }
}
