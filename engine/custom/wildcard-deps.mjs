// Wildcard dependency versions, scoped to the dependency sections.
//
// The regex version of this rule matched any JSON key whose value was "x",
// "latest" or "*", so a description, a keyword or an engines entry read as a
// supply-chain finding. Whether `"latest"` is a dependency is a property of the
// enclosing object, which a line pattern cannot see, so this walks the braces.

const SECTION = /"(dependencies|devDependencies|optionalDependencies|peerDependencies|overrides|resolutions)"\s*:\s*\{/g;
const ENTRY = /"([^"]+)"\s*:\s*"(\*|latest|x|>=\s*0\.0\.0)"/g;

export function check({ lines }) {
  const hits = [];
  let depth = 0; // brace depth inside the current dependency section; 0 = outside

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    let from = 0;

    if (depth === 0) {
      SECTION.lastIndex = 0;
      const open = SECTION.exec(line);
      if (!open) continue;
      from = open.index + open[0].length;
      depth = 1;
    }

    // Walk the rest of the line, counting braces and testing entries that sit
    // at the section's own level (depth 1) or inside nested override objects.
    const rest = line.slice(from);
    ENTRY.lastIndex = 0;
    let m;
    while ((m = ENTRY.exec(rest)) !== null) {
      hits.push({ line: i + 1, column: from + m.index + 1 });
    }
    for (const ch of rest) {
      if (ch === '{') depth += 1;
      else if (ch === '}') depth -= 1;
    }
    if (depth < 0) depth = 0;
  }

  return hits;
}
