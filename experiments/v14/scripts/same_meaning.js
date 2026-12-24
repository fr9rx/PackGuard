"use strict";

const { execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");

/* Returns the value of --name in argv, or fallback when it is not given. */
function option(name, fallback) {
  const at = process.argv.indexOf("--" + name);
  return at < 0 ? fallback : process.argv[at + 1];
}

const acorn = require(path.resolve(option("acorn", "node_modules/acorn")));

/* Returns the JavaScript files below dir as sorted full paths. */
function jsFiles(dir) {
  const found = [];
  const walk = (at) => {
    for (const entry of fs.readdirSync(at, { withFileTypes: true })) {
      const next = path.join(at, entry.name);
      if (entry.isDirectory()) walk(next);
      else if (/\.(js|cjs|mjs)$/.test(entry.name)) found.push(next);
    }
  };
  walk(dir);
  return found.sort();
}

/* Returns the syntax tree of text as module or script, or null when it does not parse. */
function parse(text) {
  for (const sourceType of ["module", "script"]) {
    try {
      return acorn.parse(text, { ecmaVersion: "latest", sourceType, allowReturnOutsideFunction: true,
        allowAwaitOutsideFunction: true, allowHashBang: true });
    } catch (e) {
      continue;
    }
  }
  return null;
}

/* Returns the text a node always gives, or null: a string, or a template without expressions. */
function plainText(node) {
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node.type === "TemplateLiteral" && node.expressions.length === 0) return node.quasis[0].value.cooked;
  return null;
}

/* Returns the text that String() makes of a constant node, or null. */
function constantText(node) {
  const text = plainText(node);
  if (text !== null) return text;
  return node.type === "Literal" && typeof node.value === "number" ? String(node.value) : null;
}

/* Returns whether node certainly gives a string. */
function isString(node) {
  return node.type === "TemplateLiteral" || plainText(node) !== null || (node.type === "UnaryExpression" && node.operator === "typeof")
    || (node.type === "BinaryExpression" && node.operator === "+" && (isString(node.left) || isString(node.right)));
}

/* Returns a literal node for text. */
function literal(text) {
  return { type: "Literal", value: text };
}

/* Calls visit for every node that is a direct child of node. */
function eachChild(node, visit) {
  for (const key of Object.keys(node)) {
    if (key === "binding") continue;
    for (const v of [].concat(node[key])) if (v && typeof v.type === "string") visit(v, key);
  }
}

/* Calls name for every identifier that a pattern declares, and expression for what else is in it. */
function eachName(pattern, name, expression) {
  if (!pattern) return;
  if (pattern.type === "Identifier") name(pattern);
  else if (pattern.type === "ObjectPattern") pattern.properties.forEach((p) => {
    if (p.computed) expression(p.key);
    eachName(p.type === "Property" ? p.value : p, name, expression);
  });
  else if (pattern.type === "ArrayPattern") pattern.elements.forEach((e) => eachName(e, name, expression));
  else if (pattern.type === "RestElement") eachName(pattern.argument, name, expression);
  else if (pattern.type === "AssignmentPattern") {
    eachName(pattern.left, name, expression);
    expression(pattern.right);
  } else expression(pattern);
}

/*
 * Finds the variable every identifier means, by scope, and stores it as its
 * binding: how often it is declared and assigned, and its first value.
 */
function resolve(tree) {
  const scope = (outer, isFunction) => {
    const s = { names: new Map(), outer };
    s.holder = isFunction ? s : outer.holder;
    return s;
  };
  const declare = (s, id, init) => {
    if (!s.names.has(id.name)) s.names.set(id.name, { declared: 0, assigned: 0, init: null });
    const binding = s.names.get(id.name);
    binding.declared++;
    if (init) binding.init = init;
  };
  const hoist = (node, s, vars) => {
    if (node.type === "VariableDeclaration") {
      const to = node.kind === "var" ? s.holder : s;
      for (const d of node.declarations) eachName(d.id, (id) => declare(to, id, d.id === id ? d.init : null), () => {});
    } else if ((node.type === "FunctionDeclaration" || node.type === "ClassDeclaration") && node.id && !vars) declare(s, node.id, null);
    else if (node.type === "ImportDeclaration") node.specifiers.forEach((p) => declare(s, p.local, null));
  };
  const late = [];
  const walk = (node, s, isBody) => {
    if (/^(Function|Arrow)/.test(node.type)) {
      const inner = scope(s, true);
      if (node.type === "FunctionExpression" && node.id) declare(inner, node.id, null);
      for (const p of node.params) eachName(p, (id) => declare(inner, id, null), (e) => walk(e, inner));
      walk(node.body, inner, true);
      return;
    }
    if (node.type === "ExportNamedDeclaration" && node.declaration) {
      walk(node.declaration, s);
      return;
    }
    let inner = s;
    if (/^(BlockStatement|For|Switch|Class|CatchClause|StaticBlock)/.test(node.type) && !isBody) inner = scope(s, node.type === "StaticBlock");
    if (node.type === "CatchClause" && node.param) eachName(node.param, (id) => declare(inner, id, null), (e) => walk(e, inner));
    if (/^Class/.test(node.type) && node.id) declare(inner, node.id, null);
    if (node.type === "VariableDeclaration") {
      hoist(node, s);
      for (const d of node.declarations) {
        eachName(d.id, () => {}, (e) => walk(e, s));
        if (d.init) walk(d.init, s);
      }
      return;
    }
    if (node.type === "FunctionDeclaration") return;
    if (node.type === "Identifier") {
      late.push([node, s, 0]);
      return;
    }
    if (node.type === "AssignmentExpression" || node.type === "UpdateExpression" || node.type === "ForInStatement" || node.type === "ForOfStatement") {
      const target = node.left || node.argument;
      if (target.type !== "VariableDeclaration") eachName(target, (id) => late.push([id, inner, 1]), () => {});
      else target.declarations.forEach((d) => eachName(d.id, (id) => late.push([id, inner, 1]), () => {}));
    }
    eachChild(node, (child, key) => {
      const isName = !node.computed && ((node.type === "MemberExpression" && key === "property")
        || (/^(Property|MethodDefinition|PropertyDefinition)$/.test(node.type) && key === "key"))
        || /^(Labeled|Break|Continue)Statement$/.test(node.type) && key === "label" || node.type === "MetaProperty"
        || /^(Import|Export).*Specifier$/.test(node.type) || (/^Class/.test(node.type) && key === "id");
      if (!isName && child !== node.param) {
        if (/^(Function|Class)Declaration$/.test(child.type)) hoist(child, inner);
        walk(child, inner);
      }
    });
  };
  walk(tree, scope(null, true));
  for (const [id, from, assigned] of late) {
    let s = from;
    while (s && !s.names.has(id.name)) s = s.outer;
    if (!s) continue;
    id.binding = s.names.get(id.name);
    id.binding.assigned += assigned;
  }
}

/* Returns the constant that a variable declared once and never assigned stands for, folded, or null. */
function constantOf(binding) {
  if (binding.constant === undefined) {
    binding.constant = null;
    if (binding.declared === 1 && binding.assigned === 0 && binding.init) {
      const value = fold(binding.init);
      if (constantText(value) !== null || (value.type === "ArrayExpression" && value.elements.every((e) => e && constantText(e) !== null)))
        binding.constant = value;
    }
  }
  return binding.constant;
}

/*
 * Returns node with the constant strings in it worked out, by JavaScript's
 * own operators: joins, join(), concat(), reversed texts, character codes
 * and sums of numbers. Variables that always hold a constant count as it
 * inside such an expression.
 */
function fold(node) {
  if (Array.isArray(node)) return node.map(fold);
  if (!node || typeof node.type !== "string") return node;
  const out = { type: node.type };
  for (const key of Object.keys(node)) {
    if (key === "type" || key === "start" || key === "end" || key === "raw" || key === "sourceType" || key === "binding") continue;
    const tag = node.type === "TaggedTemplateExpression" && key === "quasi";
    out[key] = tag ? { type: "Tagged", quasis: node.quasi.quasis.map((q) => q.value.raw), expressions: fold(node.quasi.expressions) }
      : typeof node[key] === "bigint" ? String(node[key]) + "n" : node[key] instanceof RegExp ? String(node[key]) : fold(node[key]);
  }
  if (out.type === "Literal" || (out.type === "TemplateLiteral" && plainText(out) !== null)) {
    const text = plainText(out);
    return text !== null ? literal(text) : { type: "Literal", value: out.regex ? out.regex : out.value };
  }
  if (out.type === "Identifier" && node.binding && constantOf(node.binding)) constants.set(out, constantOf(node.binding));
  const known = (n) => constants.get(n) || n;
  if (out.type === "TemplateLiteral" && out.expressions.every((e) => constantText(known(e)) !== null)) {
    const text = out.quasis.map((q, i) => q.value.cooked + (i < out.expressions.length ? constantText(known(out.expressions[i])) : "")).join("");
    constants.set(out, literal(text));
    return out;
  }
  if (out.type === "BinaryExpression") {
    const left = known(out.left), right = known(out.right);
    const a = constantText(left), b = constantText(right);
    if (a !== null && b !== null && plainText(left) === null && plainText(right) === null) {
      const x = left.value, y = right.value;
      const sum = { "+": x + y, "-": x - y, "*": x * y, "/": x / y }[out.operator];
      if (sum !== undefined) constants.set(out, { type: "Literal", value: sum });
      return out;
    }
    if (out.operator !== "+") return out;
    if (a !== null && b !== null) return literal(a + b);
    if (b !== null && left.type === "BinaryExpression" && left.operator === "+" && isString(known(left.left)) | isString(known(left.right))) {
      const end = constantText(known(left.right));
      if (end !== null) return { type: "BinaryExpression", left: left.left, operator: "+", right: literal(end + b) };
    }
  }
  if (out.type === "CallExpression" && out.callee.type === "MemberExpression") return foldCall(out, known);
  return out;
}

const constants = new WeakMap();

/* Returns call node with its result in its place when it is a text method on constants. */
function foldCall(node, known) {
  const name = node.callee.computed ? plainText(node.callee.property) : node.callee.property.name;
  const object = known(node.callee.object);
  const args = node.arguments.map(known);
  const texts = args.map(constantText);
  if (name === "concat" && plainText(object) !== null && texts.every((t) => t !== null)) return literal(plainText(object).concat(...texts));
  if (name === "join" && object.type === "ArrayExpression" && args.length < 2 && texts.every((t) => t !== null)
    && object.elements.every((e) => e && constantText(known(e)) !== null))
    return literal(object.elements.map((e) => constantText(known(e))).join(...texts));
  if (name === "fromCharCode" && object.type === "Identifier" && object.name === "String" && args.length > 0
    && args.every((a) => a.type === "Literal" && typeof a.value === "number"))
    return literal(String.fromCharCode(...args.map((a) => a.value)));
  if (name === "apply" && object.type === "MemberExpression" && object.property.name === "fromCharCode" && args.length === 2
    && args[1].type === "ArrayExpression" && args[1].elements.every((e) => typeof e.value === "number"))
    return literal(String.fromCharCode(...args[1].elements.map((e) => e.value)));
  if (name === "split" && plainText(object) !== null && args.length === 1 && plainText(args[0]) !== null)
    return { type: "ArrayExpression", elements: plainText(object).split(plainText(args[0])).map(literal) };
  if (name === "reverse" && node.callee.object.type === "ArrayExpression" && args.length === 0)
    return { type: "ArrayExpression", elements: node.callee.object.elements.slice().reverse() };
  return node;
}

/* Returns the path and both sides of the first place where two folded trees differ, or null. */
function difference(a, b, at) {
  if (a === b || (a !== a && b !== b)) return null;
  if (a && b && typeof a === "object" && typeof b === "object") {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const key of keys) {
      const found = difference(a[key], b[key], at + "." + key);
      if (found) return found;
    }
    return null;
  }
  return { at, before: JSON.stringify(a), after: JSON.stringify(b) };
}

/*
 * Cleans every file below --folder with --packguard and compares the syntax
 * trees before and after, once constant strings are worked out on both
 * sides by JavaScript itself. Lists the files that still differ, for reading
 * by hand, and writes everything to --out.
 */
function main() {
  const tool = path.resolve(option("packguard"));
  const result = { files: 0, changed: 0, same: 0, unparsed: 0, different: [], changed_files: [] };
  for (const file of jsFiles(path.resolve(option("folder")))) {
    const before = fs.readFileSync(file);
    const after = execFileSync(tool, ["clean", file], { maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "ignore"] });
    result.files++;
    if (before.equals(after)) continue;
    result.changed++;
    const name = path.relative(option("folder"), file).replace(/\\/g, "/");
    result.changed_files.push(name);
    const a = parse(before.toString("utf8")), b = parse(after.toString("utf8"));
    if (!a || !b) {
      result.unparsed++;
      result.different.push({ file: name, at: "does not parse" });
      continue;
    }
    resolve(a);
    resolve(b);
    const found = difference(fold(a), fold(b), "");
    if (found) result.different.push({ file: name, ...found });
    else result.same++;
  }
  fs.writeFileSync(option("out"), JSON.stringify(result, null, 1) + "\n");
  console.log("%d files, %d changed, %d the same after folding, %d to read", result.files, result.changed, result.same, result.different.length);
}

main();
