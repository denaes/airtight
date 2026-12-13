// Lifecycle status for runtimes, base images and managed services, from
// endoflife.date. This is end-of-life data, not vulnerability data: there is
// no mapping from "PostgreSQL 15.4" to CVEs in OSV, so what is reported here is
// "no longer receives security fixes", "in paid extended support", or "behind
// the latest patch of its release line", and nothing more.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { request } from './http.mjs';
import { compareVersions } from './version.mjs';

const EOL_URL = 'https://endoflife.date/api/';
export const EOL_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const DAY = 24 * 60 * 60 * 1000;

function cachePath(cacheDir) {
  if (!cacheDir) return join(process.cwd(), '.airtight', 'cache', 'eol.json');
  if (cacheDir.endsWith('.json')) return resolve(cacheDir);
  return join(resolve(cacheDir), 'eol.json');
}

/**
 * @returns {{ cycles: Map<string, object[]>, status: {complete, unavailable: string[], unknownProducts: string[], errors: string[], oldestFetchedAt}}}
 */
export async function lookupEol(products, {
  cacheDir, offline = false, timeoutMs = 15000, retries = 1,
  maxAgeMs = EOL_MAX_AGE_MS, fetchImpl, now = Date.now,
} = {}) {
  const doFetch = fetchImpl || ((...a) => globalThis.fetch(...a));
  const file = cachePath(cacheDir);
  let cache = {};
  try { if (existsSync(file)) cache = JSON.parse(readFileSync(file, 'utf8')) || {}; } catch { cache = {}; }
  const t = now();
  const cycles = new Map();
  const status = { complete: true, unavailable: [], unknownProducts: [], errors: [], oldestFetchedAt: null };
  let dirty = false;
  let oldest = Infinity;

  for (const product of [...new Set(products)].sort()) {
    let entry = cache[product];
    const fresh = entry && t - entry.fetchedAt <= maxAgeMs;
    if (!fresh && !offline) {
      try {
        const data = await request(doFetch, `${EOL_URL}${encodeURIComponent(product)}.json`, { method: 'GET' }, { timeoutMs, retries });
        if (!Array.isArray(data)) throw new Error('malformed response');
        entry = { fetchedAt: t, cycles: data };
        cache[product] = entry;
        dirty = true;
      } catch (err) {
        const msg = String(err?.message || err);
        if (/HTTP 404/.test(msg)) {
          entry = { fetchedAt: t, cycles: null };
          cache[product] = entry;
          dirty = true;
        } else if (status.errors.length < 5) {
          status.errors.push(`${product}: ${msg}`);
        }
      }
    }
    if (!entry) {
      status.unavailable.push(product);
      status.complete = false;
      continue;
    }
    if (entry.cycles === null) { status.unknownProducts.push(product); continue; }
    if (!(t - entry.fetchedAt <= maxAgeMs)) status.complete = false; // stale cache
    oldest = Math.min(oldest, entry.fetchedAt);
    cycles.set(product, entry.cycles);
  }
  if (Number.isFinite(oldest)) status.oldestFetchedAt = new Date(oldest).toISOString();
  if (dirty) {
    try { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, JSON.stringify(cache), 'utf8'); } catch { /* fail open */ }
  }
  return { cycles, status };
}

const dateMs = (v) => (typeof v === 'string' ? Date.parse(v) : null);

/** The release line a version belongs to: longest cycle that prefixes it. */
export function findCycle(cycles, version) {
  const v = String(version).replace(/^v/i, '');
  let best = null;
  for (const c of cycles) {
    const id = String(c.cycle);
    if (v === id || v.startsWith(`${id}.`) || v.startsWith(`${id}-`)) {
      if (!best || id.length > String(best.cycle).length) best = c;
    }
  }
  if (best) return best;
  // A bare major (`redis:7`, `node:22` against minor-numbered lines) floats to
  // the newest minor of that major, so it is the newest line starting with it.
  const floating = cycles.filter((c) => String(c.cycle).startsWith(`${v}.`))
    .sort((a, b) => compareVersions(String(b.cycle), String(a.cycle)))[0];
  return floating ? { ...floating, floating: true } : null;
}

function isEnded(c, nowMs) {
  if (c.eol === true) return true;
  const ms = dateMs(c.eol);
  return ms !== null && ms <= nowMs;
}

// AWS Lambda runtimes: `support` is the deprecation date (security patches stop)
// and `eol` is when function updates are blocked. Release lines are named by
// family (nodejs20.x, python3.12), so only the same family is a valid target.
const lambdaFamily = (c) => (String(c.cycle).match(/^[a-z]+/i) || [''])[0];
const lambdaNum = (c) => String(c.cycle).replace(/^[a-z.]+/i, '').replace(/\.x$/, '');

function recommendLambda(cycles, current, nowMs) {
  const fam = lambdaFamily(current);
  const live = cycles.filter((c) => lambdaFamily(c) === fam && !(dateMs(c.support) !== null && dateMs(c.support) <= nowMs) && !isEnded(c, nowMs))
    .sort((a, b) => compareVersions(lambdaNum(a), lambdaNum(b)));
  const newer = live.find((c) => compareVersions(lambdaNum(c), lambdaNum(current)) > 0);
  return (newer || live[live.length - 1])?.cycle ?? null;
}

/** Oldest still-supported release line newer than the current one (smallest jump). */
function recommend(cycles, current, nowMs) {
  const supported = cycles.filter((c) => !isEnded(c, nowMs));
  const newer = supported.filter((c) => compareVersions(String(c.cycle), String(current.cycle)) > 0)
    .sort((a, b) => compareVersions(String(a.cycle), String(b.cycle)));
  const pick = newer[0] || supported.sort((a, b) => compareVersions(String(b.cycle), String(a.cycle)))[0];
  return pick ? String(pick.cycle) : null;
}

/**
 * Turn a component's version into a lifecycle finding, or null when it is
 * supported and current. `{ unknownCycle: true }` when the version matches no
 * release line (so it was not actually checked).
 *
 * @returns {null | { unknownCycle: true } | { state, severity, summary, details, cycle, target, eol, extendedUntil }}
 */
export function classifyLifecycle(product, version, cycles, nowMs = Date.now()) {
  const cycle = findCycle(cycles, version);
  if (!cycle) return { unknownCycle: true };
  if (product === 'aws-lambda') return classifyLambda(cycle, cycles, nowMs);

  const eolMs = dateMs(cycle.eol);
  const extMs = dateMs(cycle.extendedSupport);
  const label = `${product} ${cycle.cycle}`;
  const target = recommend(cycles, cycle, nowMs);
  const base = { cycle: String(cycle.cycle), target, eol: typeof cycle.eol === 'string' ? cycle.eol : null };

  if (isEnded(cycle, nowMs)) {
    if (extMs !== null && extMs > nowMs) {
      return {
        ...base, state: 'extended-support', severity: 'medium', extendedUntil: cycle.extendedSupport,
        summary: `${label}: standard support ended ${cycle.eol}; running in paid extended support until ${cycle.extendedSupport}`,
        details: 'Extended support keeps security fixes coming but is billed at a premium and ends on a fixed date, after which the provider may upgrade it for you.',
      };
    }
    return {
      ...base, state: 'end-of-life', severity: 'high',
      summary: `${label} reached end of life${typeof cycle.eol === 'string' ? ` on ${cycle.eol}` : ''}: no more security fixes`,
      details: 'A release line past end of life receives no security patches, so every newly found vulnerability in it stays open.',
    };
  }
  if (eolMs !== null && eolMs - nowMs <= 90 * DAY) {
    return {
      ...base, state: 'ending-soon', severity: 'medium',
      summary: `${label} reaches end of life on ${cycle.eol}`,
      details: 'Support ends within 90 days. Plan the upgrade before it becomes an unpatched release line.',
    };
  }
  if (eolMs !== null && eolMs - nowMs <= 180 * DAY) {
    return {
      ...base, state: 'ending-soon', severity: 'low',
      summary: `${label} reaches end of life on ${cycle.eol}`,
      details: 'Support ends within 180 days.',
    };
  }

  // Supported. Behind the latest patch of its own line? Only when the version
  // names a patch (not just the line) and `latest` is a plain dotted number.
  const v = String(version).replace(/^v/i, '');
  const latest = String(cycle.latest || '');
  if (!cycle.floating && v !== String(cycle.cycle) && /^\d+(\.\d+)+$/.test(latest) && /^\d+(\.\d+)+$/.test(v)
    && compareVersions(latest, v) > 0) {
    return {
      ...base, state: 'behind-patch', severity: 'low', target: latest,
      summary: `${label}: running ${v}, latest in this line is ${latest}`,
      details: 'Patch releases carry security fixes. This is not a CVE match: it says only that newer patches of the same line exist.',
    };
  }
  return null;
}

function classifyLambda(cycle, cycles, nowMs) {
  const depMs = dateMs(cycle.support);
  const blockMs = dateMs(cycle.eol);
  const target = recommendLambda(cycles, cycle, nowMs);
  const base = { cycle: String(cycle.cycle), target, eol: typeof cycle.eol === 'string' ? cycle.eol : null };
  const label = `aws-lambda ${cycle.cycle}`;
  if (blockMs !== null && blockMs <= nowMs) {
    return { ...base, state: 'end-of-life', severity: 'high',
      summary: `${label}: function updates have been blocked since ${cycle.eol}${cycle.support ? ` (deprecated ${cycle.support})` : ''}`,
      details: 'AWS no longer patches this runtime and no longer lets you update functions that use it.' };
  }
  if (depMs !== null && depMs <= nowMs) {
    return { ...base, state: 'end-of-life', severity: 'high',
      summary: `${label} was deprecated on ${cycle.support}: no more security patches; updates are blocked from ${cycle.eol}`,
      details: 'After deprecation AWS stops patching the runtime. The function keeps running, unpatched, until AWS blocks creating and then updating it.' };
  }
  if (depMs !== null && depMs - nowMs <= 90 * DAY) {
    return { ...base, state: 'ending-soon', severity: 'medium',
      summary: `${label} is deprecated on ${cycle.support}`,
      details: 'Security patches for this Lambda runtime stop within 90 days.' };
  }
  if (depMs !== null && depMs - nowMs <= 180 * DAY) {
    return { ...base, state: 'ending-soon', severity: 'low',
      summary: `${label} is deprecated on ${cycle.support}`, details: 'Security patches for this Lambda runtime stop within 180 days.' };
  }
  return null;
}
