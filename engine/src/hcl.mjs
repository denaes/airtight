// A deliberately small HCL reader: enough to find resource and module blocks
// and read their top-level attributes (`engine_version = "15.4"`), resolving
// `var.x` through variable defaults and .tfvars. It is not a Terraform
// evaluator. Anything it cannot read becomes `unresolved`, never a guess.

/**
 * Remove comments, keep strings, keep every newline so line numbers hold.
 * `quotes` lists the string delimiters; `hash` says whether # starts a comment
 * (HCL and TOML yes, TypeScript no).
 */
export function stripComments(src, { quotes = '"', hash = true } = {}) {
  let out = '';
  let i = 0;
  let inStr = false;
  let quote = '"';
  while (i < src.length) {
    const c = src[i];
    const n = src[i + 1];
    if (inStr) {
      out += c;
      if (c === '\\') { out += n ?? ''; i += 2; continue; }
      if (c === quote) inStr = false;
      i += 1;
      continue;
    }
    if (quotes.includes(c)) { inStr = true; quote = c; out += c; i += 1; continue; }
    if ((hash && c === '#') || (c === '/' && n === '/')) {
      while (i < src.length && src[i] !== '\n') i += 1;
      continue;
    }
    if (c === '/' && n === '*') {
      const end = src.indexOf('*/', i + 2);
      const seg = src.slice(i, end < 0 ? src.length : end + 2);
      out += seg.replace(/[^\n]/g, ' ');
      i += seg.length;
      continue;
    }
    out += c;
    i += 1;
  }
  return out;
}

const STRING = /"(?:[^"\\\n]|\\.)*"/g;
const depthDelta = (line) => {
  const bare = line.replace(STRING, '""');
  let d = 0;
  for (const ch of bare) {
    if (ch === '{' || ch === '[' || ch === '(') d += 1;
    else if (ch === '}' || ch === ']' || ch === ')') d -= 1;
  }
  return d;
};

/** Top-level attributes of a block body: Map(name -> { raw, line }). */
function topAttrs(body, firstLine) {
  const attrs = new Map();
  let depth = 0;
  body.split('\n').forEach((line, idx) => {
    if (depth === 0) {
      const m = line.match(/^\s*([A-Za-z_][\w-]*)\s*=\s*(.+?)\s*$/);
      if (m && !attrs.has(m[1])) attrs.set(m[1], { raw: m[2], line: firstLine + idx });
    }
    depth += depthDelta(line);
    if (depth < 0) depth = 0;
  });
  return attrs;
}

/** { type, labels, attrs, line } for every top-level block. */
export function parseBlocks(source) {
  const src = stripComments(source);
  const re = /^[ \t]*(resource|module|data|variable|provider|terraform|locals)\b((?:[ \t]+"[^"\n]*")*)[ \t]*\{/gm;
  const blocks = [];
  let m;
  while ((m = re.exec(src)) !== null) {
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let inStr = false;
    let end = -1;
    for (let i = open; i < src.length; i += 1) {
      const c = src[i];
      if (inStr) {
        if (c === '\\') i += 1;
        else if (c === '"') inStr = false;
        continue;
      }
      if (c === '"') inStr = true;
      else if (c === '{') depth += 1;
      else if (c === '}') {
        depth -= 1;
        if (depth === 0) { end = i; break; }
      }
    }
    if (end < 0) continue;
    const line = src.slice(0, m.index).split('\n').length + (m[0].startsWith('\n') ? 1 : 0);
    const bodyStartLine = src.slice(0, open + 1).split('\n').length;
    const labels = [...m[2].matchAll(/"([^"]*)"/g)].map((x) => x[1]);
    blocks.push({
      type: m[1], labels, line,
      attrs: topAttrs(src.slice(open + 1, end), bodyStartLine),
    });
    re.lastIndex = end;
  }
  return blocks;
}

/**
 * @returns {{ values: string[] } | { ref: string } | { unresolved: string }}
 */
export function parseValue(raw) {
  const s = String(raw).trim().replace(/,$/, '');
  let m = s.match(/^"((?:[^"\\]|\\.)*)"$/);
  if (m) {
    const inner = m[1];
    const interp = inner.match(/^\$\{\s*var\.(\w+)\s*\}$/);
    if (interp) return { ref: interp[1] };
    if (inner.includes('${')) return { unresolved: 'string with interpolation' };
    return { values: [inner] };
  }
  m = s.match(/^var\.(\w+)$/);
  if (m) return { ref: m[1] };
  if (/^(\d+(\.\d+)*|true|false)$/.test(s)) return { values: [s] };
  return { unresolved: s.length > 40 ? `${s.slice(0, 37)}...` : s };
}

/** Variable defaults declared in the given parsed blocks, plus tfvars values. */
export function collectVariables(blockLists, tfvarsTexts = []) {
  const vars = new Map();
  const add = (name, v) => {
    if (!vars.has(name)) vars.set(name, new Set());
    vars.get(name).add(v);
  };
  for (const blocks of blockLists) {
    for (const b of blocks) {
      if (b.type !== 'variable' || !b.labels[0]) continue;
      const d = b.attrs.get('default');
      const pv = d ? parseValue(d.raw) : null;
      if (pv?.values) add(b.labels[0], pv.values[0]);
    }
  }
  for (const text of tfvarsTexts) {
    const re = /^[ \t]*([A-Za-z_][\w-]*)\s*=\s*"?([^"\n#]+?)"?\s*(?:#.*)?$/gm;
    let m;
    while ((m = re.exec(stripComments(text))) !== null) add(m[1], m[2].trim());
  }
  return vars;
}

/**
 * Resolve an attribute to concrete values.
 * @returns {{ values: string[], line: number } | { unresolved: string, line: number } | null}
 */
export function resolveAttr(block, name, vars) {
  const a = block.attrs.get(name);
  if (!a) return null;
  const pv = parseValue(a.raw);
  if (pv.values) return { values: pv.values, line: a.line };
  if (pv.ref) {
    const found = vars.get(pv.ref);
    if (found && found.size) return { values: [...found], line: a.line };
    return { unresolved: `var.${pv.ref} has no default or .tfvars value in this directory`, line: a.line };
  }
  return { unresolved: pv.unresolved, line: a.line };
}
