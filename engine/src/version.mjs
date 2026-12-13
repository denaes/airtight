// Loose version comparison, enough to pick "the fix that applies to the
// version you have" out of an advisory that lists fixes for several release
// lines. It is not a full semver, PEP 440 or Go-module implementation; it
// compares numeric segments, then treats a pre-release as lower than the
// release it precedes. When two versions cannot be compared sensibly it
// returns 0 rather than guessing.

function parts(v) {
  const s = String(v).trim().replace(/^[vV]/, '').split('+')[0];
  const m = s.match(/^(\d+(?:\.\d+)*)(?:[-.]?(.*))?$/);
  if (!m) return null;
  return { nums: m[1].split('.').map(Number), pre: m[2] || '' };
}

/** @returns {number} negative if a < b, positive if a > b, 0 if equal or unknown */
export function compareVersions(a, b) {
  const pa = parts(a);
  const pb = parts(b);
  if (!pa || !pb) return 0;
  const len = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < len; i += 1) {
    const d = (pa.nums[i] ?? 0) - (pb.nums[i] ?? 0);
    if (d !== 0) return d;
  }
  if (pa.pre === pb.pre) return 0;
  if (!pa.pre) return 1;
  if (!pb.pre) return -1;
  return pa.pre < pb.pre ? -1 : 1;
}

export function maxVersion(versions) {
  let best = null;
  for (const v of versions) {
    if (v == null) continue;
    if (best === null || compareVersions(v, best) > 0) best = v;
  }
  return best;
}
