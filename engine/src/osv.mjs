// OSV vulnerability advisory queries and caching.
//
// Two-step lookup, because that is what the API does:
//   1. POST /v1/querybatch  -> per package, the advisory IDs that apply.
//      The batch answer carries only {id, modified}: no severity, no summary,
//      no fix. It is also paged (next_page_token), which must be followed.
//   2. GET  /v1/vulns/{id}  -> the full record, fetched once per ID and cached.
//
// A failed lookup never stays silent. Every call returns a coverage object that
// says how many packages were really checked, against which source, and how old
// the data is, so a caller can say "NOT CHECKED" instead of implying clean.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { findingId, priorityOf, sortFindings } from './findings.mjs';
import { parseCvssVector } from './cvss.mjs';
import { compareVersions, maxVersion } from './version.mjs';
import { request } from './http.mjs';

const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns/';
const BATCH_SIZE = 100;
const MAX_PAGES = 20;
const HYDRATE_CONCURRENCY = 8;

export const DEFAULT_TIMEOUT_MS = 15000;
export const DEFAULT_MAX_AGE_MS = 6 * 60 * 60 * 1000;

function resolveCacheFile(cacheDir) {
  if (!cacheDir) {
    return join(process.cwd(), '.airtight', 'cache', 'osv.json');
  }
  if (cacheDir.endsWith('.json')) {
    return resolve(cacheDir);
  }
  return join(resolve(cacheDir), 'osv.json');
}

function readCache(filePath) {
  try {
    if (existsSync(filePath)) {
      const data = JSON.parse(readFileSync(filePath, 'utf8'));
      if (data && typeof data === 'object' && !Array.isArray(data)) return data;
    }
  } catch {
    // Fail open on corrupt cache
  }
  return {};
}

function writeCache(filePath, data) {
  try {
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, JSON.stringify(data), 'utf8');
  } catch {
    // Fail open on write errors
  }
}

function severityFromScore(score) {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  return 'low';
}

export function mapSeverity(vuln) {
  const dbSev = vuln.database_specific?.severity || vuln.ecosystem_specific?.severity;
  if (typeof dbSev === 'string') {
    const s = dbSev.toLowerCase().trim();
    if (s === 'critical') return 'critical';
    if (s === 'high') return 'high';
    if (s === 'moderate' || s === 'medium') return 'medium';
    if (s === 'low') return 'low';
  }

  let cvssScore = null;
  if (typeof vuln.database_specific?.cvss_score === 'number') {
    cvssScore = vuln.database_specific.cvss_score;
  } else if (Array.isArray(vuln.severity)) {
    for (const item of vuln.severity) {
      if (typeof item?.score === 'number') {
        cvssScore = item.score;
        break;
      }
      if (typeof item?.score === 'string') {
        const raw = item.score.trim();
        if (/^\d+(\.\d+)?$/.test(raw)) {
          cvssScore = parseFloat(raw);
          break;
        }
        // The usual shape in OSV is a CVSS vector string, not a number.
        try {
          cvssScore = parseCvssVector(raw).score;
          break;
        } catch {
          // CVSS v2 / v4 vectors are not scored here; fall through.
        }
      }
    }
  }

  if (cvssScore !== null) return severityFromScore(cvssScore);

  return 'medium';
}

function extractCwe(vuln) {
  const db = vuln.database_specific;
  if (db) {
    if (Array.isArray(db.cwe_ids) && db.cwe_ids.length > 0) {
      const match = String(db.cwe_ids[0]).match(/CWE-\d+/i);
      if (match) return match[0].toUpperCase();
    }
    if (typeof db.cwe === 'string') {
      const match = db.cwe.match(/CWE-\d+/i);
      if (match) return match[0].toUpperCase();
    }
    if (Array.isArray(db.cwes) && db.cwes.length > 0) {
      const match = String(db.cwes[0]).match(/CWE-\d+/i);
      if (match) return match[0].toUpperCase();
    }
  }
  if (Array.isArray(vuln.references)) {
    for (const ref of vuln.references) {
      if (ref?.url) {
        const match = ref.url.match(/CWE-(\d+)/i);
        if (match) return `CWE-${match[1]}`;
        const matchDef = ref.url.match(/definitions\/(\d+)\.html/i);
        if (matchDef) return `CWE-${matchDef[1]}`;
      }
    }
  }
  return null;
}

/**
 * All fixed versions the advisory lists for this package, in the order given.
 */
function fixedVersionsOf(vuln, pkg) {
  const out = [];
  if (!Array.isArray(vuln.affected)) return out;
  for (const aff of vuln.affected) {
    if (aff?.package?.name && aff.package.name !== pkg.name) continue;
    if (!Array.isArray(aff.ranges)) continue;
    for (const range of aff.ranges) {
      if (!Array.isArray(range.events)) continue;
      for (const ev of range.events) {
        if (ev?.fixed) out.push(String(ev.fixed));
      }
    }
  }
  return out;
}

/**
 * The fix that applies to the version in use: the lowest fixed version above
 * the installed one. An advisory that covers 3.x and 4.x lists a fix for each
 * line, and the first listed is frequently for a line the project is not on.
 */
function extractFix(vuln, pkg) {
  const fixed = fixedVersionsOf(vuln, pkg);
  if (fixed.length > 0) {
    const above = fixed.filter((v) => compareVersions(v, pkg.version) > 0);
    const pool = above.length > 0 ? above : fixed;
    return pool.reduce((best, v) => (compareVersions(v, best) < 0 ? v : best));
  }
  // An explicit version list with no fixed event is "affected versions", not a
  // fix; reporting it as one told people to upgrade to a broken version.
  return null;
}

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

/**
 * OSV publishes one issue under several identifiers (GHSA-..., PYSEC-...,
 * CVE-...), cross-referenced through `aliases`. Counting each as its own
 * advisory inflates a report several times over, so records that name each
 * other are one advisory. Returns arrays of ids.
 */
function groupByAlias(ids, vulnFor) {
  const parent = new Map(ids.map((i) => [i, i]));
  const find = (x) => {
    while (parent.get(x) !== x) { parent.set(x, parent.get(parent.get(x))); x = parent.get(x); }
    return x;
  };
  const owner = new Map();
  for (const id of ids) {
    for (const k of [id, ...(vulnFor(id)?.aliases || [])]) {
      if (owner.has(k)) parent.set(find(id), find(owner.get(k)));
      else owner.set(k, id);
    }
  }
  const groups = new Map();
  for (const id of ids) {
    const r = find(id);
    if (!groups.has(r)) groups.set(r, []);
    groups.get(r).push(id);
  }
  return [...groups.values()];
}

const idRank = (id) => (id.startsWith('GHSA-') ? 0 : id.startsWith('CVE-') ? 1 : 2);

function cveOf(vuln) {
  if (/^CVE-/i.test(vuln.id)) return vuln.id;
  const alias = (vuln.aliases || []).find((a) => /^CVE-/i.test(a));
  return alias || null;
}

function hasDetail(v) {
  return Boolean(v && (v.summary || v.details || v.affected || v.database_specific || v.severity));
}

/** Drop the bulky explicit version list when ranges already describe it. */
function slim(vuln) {
  if (!Array.isArray(vuln.affected)) return vuln;
  return {
    ...vuln,
    affected: vuln.affected.map((a) =>
      Array.isArray(a.ranges) && a.ranges.length > 0 && a.versions ? { ...a, versions: undefined } : a),
  };
}

async function pool(items, limit, worker) {
  let next = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const item = items[next++];
      await worker(item);
    }
  });
  await Promise.all(runners);
}

const keyOf = (dep) => `${dep.ecosystem}:${dep.name}@${dep.version}`;

/**
 * Look up advisories for the given dependencies.
 *
 * Returns { advisories, coverage }. Never throws on network trouble; the
 * trouble is reported in `coverage` instead.
 *
 * coverage = {
 *   source: 'osv',
 *   total,            unique packages asked about
 *   checked,          packages with an answer (fresh or from cache)
 *   fresh,            answers fetched now or younger than maxAgeMs
 *   stale,            answers served from a cache older than maxAgeMs
 *   unchecked,        packages with no answer at all
 *   detailsMissing,   advisories whose full record could not be fetched
 *   offline,          the caller asked for no network
 *   complete,         every package fresh and every advisory hydrated
 *   oldestFetchedAt,  ISO time of the oldest answer used, or null
 *   errors,           up to five distinct error messages
 * }
 */
export async function lookupAdvisories(dependencies, {
  cacheDir,
  offline = false,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  retries = 1,
  maxAgeMs = DEFAULT_MAX_AGE_MS,
  fetchImpl,
  now = Date.now,
} = {}) {
  const coverage = {
    source: 'osv', total: 0, checked: 0, fresh: 0, stale: 0, unchecked: 0,
    detailsMissing: 0, offline: Boolean(offline), complete: true,
    oldestFetchedAt: null, errors: [],
  };
  if (!Array.isArray(dependencies) || dependencies.length === 0) {
    return { advisories: [], coverage };
  }

  const doFetch = fetchImpl || ((...a) => globalThis.fetch(...a));
  const net = { timeoutMs, retries };
  const t = now();
  const cacheFile = resolveCacheFile(cacheDir);
  const cache = readCache(cacheFile);
  let dirty = false;
  const noteError = (err) => {
    const msg = String(err?.message || err);
    if (!coverage.errors.includes(msg) && coverage.errors.length < 5) coverage.errors.push(msg);
  };

  const uniq = new Map();
  for (const dep of dependencies) {
    if (!dep?.name || !dep?.version || !dep?.ecosystem) continue;
    const k = keyOf(dep);
    if (!uniq.has(k)) uniq.set(k, dep);
  }
  coverage.total = uniq.size;

  // Cache entries are either legacy arrays of full vulns (no timestamp, so
  // always stale) or { fetchedAt, ids }.
  const entryAge = (e) => (e && typeof e.fetchedAt === 'number' ? t - e.fetchedAt : Infinity);
  const isFresh = (e) => entryAge(e) <= maxAgeMs;

  const idsFor = (k) => {
    const e = cache[k];
    if (Array.isArray(e)) return e.filter(Boolean).map((v) => v.id).filter(Boolean);
    return Array.isArray(e?.ids) ? e.ids : null;
  };

  // ---- Step 1: which advisories apply to which package -------------------
  const toFetch = [...uniq.entries()].filter(([k]) => !isFresh(cache[k]) || idsFor(k) === null);

  if (!offline && toFetch.length > 0) {
    for (let i = 0; i < toFetch.length; i += BATCH_SIZE) {
      const batch = toFetch.slice(i, i + BATCH_SIZE);
      const found = new Map(batch.map(([k]) => [k, new Set()]));
      const embedded = new Map();
      const failed = new Set();
      let pending = batch.map(([k, dep]) => ({ k, dep, token: null }));

      for (let page = 0; page < MAX_PAGES && pending.length > 0; page += 1) {
        const payload = {
          queries: pending.map(({ dep, token }) => ({
            package: { name: dep.name, ecosystem: dep.ecosystem },
            version: dep.version,
            ...(token ? { page_token: token } : {}),
          })),
        };
        let data;
        try {
          data = await request(doFetch, OSV_BATCH_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          }, net);
        } catch (err) {
          noteError(err);
          for (const p of pending) failed.add(p.k);
          break;
        }
        if (!Array.isArray(data?.results)) {
          noteError('malformed OSV response');
          for (const p of pending) failed.add(p.k);
          break;
        }
        const nextPending = [];
        pending.forEach((p, j) => {
          const r = data.results[j] || {};
          for (const v of r.vulns || []) {
            if (!v?.id) continue;
            found.get(p.k).add(v.id);
            if (hasDetail(v)) embedded.set(v.id, v);
          }
          if (r.next_page_token) nextPending.push({ ...p, token: r.next_page_token });
        });
        pending = nextPending;
      }
      // Pages left over after MAX_PAGES means the answer is incomplete.
      for (const p of pending) failed.add(p.k);

      for (const [k] of batch) {
        if (failed.has(k)) continue;
        cache[k] = { fetchedAt: t, ids: [...found.get(k)].sort() };
        dirty = true;
      }
      for (const [id, v] of embedded) {
        cache[`vuln:${id}`] = { fetchedAt: t, vuln: slim(v) };
        dirty = true;
      }
    }
  } else if (offline) {
    coverage.offline = true;
  }

  // ---- Step 2: full records for every advisory we will report -------------
  const needed = new Set();
  for (const [k] of uniq) for (const id of idsFor(k) || []) needed.add(id);

  const legacyVuln = (id) => {
    for (const [k] of uniq) {
      const e = cache[k];
      if (Array.isArray(e)) {
        const hit = e.find((v) => v?.id === id && hasDetail(v));
        if (hit) return hit;
      }
    }
    return null;
  };

  const hydrate = [...needed].filter((id) => !isFresh(cache[`vuln:${id}`]));
  if (!offline && hydrate.length > 0) {
    await pool(hydrate, HYDRATE_CONCURRENCY, async (id) => {
      try {
        const v = await request(doFetch, OSV_VULN_URL + encodeURIComponent(id), { method: 'GET' }, net);
        if (v?.id) {
          cache[`vuln:${id}`] = { fetchedAt: now(), vuln: slim(v) };
          dirty = true;
        }
      } catch (err) {
        noteError(err);
      }
    });
  }

  if (dirty) writeCache(cacheFile, cache);

  const vulnFor = (id) => cache[`vuln:${id}`]?.vuln || legacyVuln(id);

  // ---- Coverage -----------------------------------------------------------
  let oldest = Infinity;
  for (const [k] of uniq) {
    const e = cache[k];
    if (idsFor(k) === null) {
      coverage.unchecked += 1;
      continue;
    }
    coverage.checked += 1;
    if (isFresh(e)) coverage.fresh += 1;
    else coverage.stale += 1;
    const at = Array.isArray(e) ? 0 : e.fetchedAt;
    if (at < oldest) oldest = at;
  }
  if (Number.isFinite(oldest) && oldest > 0) coverage.oldestFetchedAt = new Date(oldest).toISOString();
  for (const id of needed) if (!vulnFor(id)) coverage.detailsMissing += 1;
  coverage.complete = coverage.unchecked === 0 && coverage.stale === 0 && coverage.detailsMissing === 0;

  // ---- Findings -----------------------------------------------------------
  const findings = [];
  const seenFindingIds = new Set();

  for (const dep of dependencies) {
    if (!dep?.name || !dep?.version || !dep?.ecosystem) continue;
    const ids = idsFor(keyOf(dep));
    if (!ids || ids.length === 0) continue;

    let relFile = dep.lockfile ? relative(process.cwd(), resolve(dep.lockfile)) : 'lockfile';
    relFile = relFile.replace(/\\/g, '/');

    for (const group of groupByAlias(ids, vulnFor)) {
      // Representative: a record with details first, then GHSA, then CVE.
      const members = [...group].sort((a, b) =>
        (hasDetail(vulnFor(b)) ? 1 : 0) - (hasDetail(vulnFor(a)) ? 1 : 0) || idRank(a) - idRank(b) || a.localeCompare(b));
      const vuln = vulnFor(members[0]) || { id: members[0] };
      const all = members.map((m) => vulnFor(m) || { id: m });
      const mergedAliases = [...new Set(all.flatMap((v) => [v.id, ...(v.aliases || [])]))].filter((a) => a !== vuln.id);
      const rule = 'dep/' + dep.ecosystem.toLowerCase() + '-advisory';
      const severity = all.map(mapSeverity).sort((a, b) => SEV_RANK[a] - SEV_RANK[b])[0];
      const confidence = 'confirmed';
      const cwe = extractCwe(vuln);
      const message = vuln.summary || `Vulnerability ${vuln.id} in ${dep.name}@${dep.version}`;
      const fix = maxVersion(all.map((v) => extractFix(v, dep)));
      const valueFingerprint = `${dep.name}@${dep.version}:${vuln.id}`;
      const id = findingId({ rule, file: relFile, valueFingerprint });

      if (seenFindingIds.has(id)) continue;
      seenFindingIds.add(id);

      const aliases = mergedAliases;
      const refs = Array.isArray(vuln.references)
        ? vuln.references.filter((r) => r?.url).slice(0, 3).map((r) => r.url)
        : [];

      findings.push({
        id,
        rule,
        title: `${vuln.id} in ${dep.name}`,
        domain: 'supply-chain',
        severity,
        confidence,
        priority: priorityOf(severity, confidence),
        disposition: 'fix',
        cwe,
        owasp: null,
        file: relFile,
        line: 1,
        column: 0,
        snippet: `${dep.name}@${dep.version}`,
        message,
        why: vuln.details || vuln.summary || message,
        fix,
        provenance: 'osv-advisory',
        redacted: false,
        valueFingerprint,
        package: {
          name: dep.name,
          version: dep.version,
          ecosystem: dep.ecosystem,
        },
        advisory: vuln.id,
        aliases,
        cve: cveOf({ id: vuln.id, aliases: mergedAliases }),
        published: vuln.published || null,
        references: refs,
        reachable: 'unknown',
        ...(dep.direct !== undefined ? { direct: dep.direct } : {}),
        ...(dep.scope !== undefined ? { scope: dep.scope } : {}),
        ...(hasDetail(vuln) ? {} : { detailsMissing: true }),
      });
    }
  }

  return { advisories: sortFindings(findings), coverage };
}

/**
 * Findings only. Kept for callers that do not need coverage; prefer
 * lookupAdvisories, which cannot hide a failed lookup.
 */
export async function queryOsv(dependencies, opts = {}) {
  return (await lookupAdvisories(dependencies, opts)).advisories;
}

/** One human line describing what was and was not checked. */
export function describeCoverage(c) {
  if (!c) return null;
  if (c.total === 0) {
    return c.errors?.length ? `advisories: INCOMPLETE: ${c.errors[0]}` : 'advisories: no dependencies found to check';
  }
  const age = c.oldestFetchedAt ? `, oldest data ${c.oldestFetchedAt}` : '';
  if (c.complete) return `advisories: checked ${c.checked}/${c.total} packages against OSV${age}`;
  const why = [];
  if (c.unchecked) why.push(`${c.unchecked} package(s) NOT CHECKED`);
  if (c.stale) why.push(`${c.stale} answered from stale cache`);
  if (c.detailsMissing) why.push(`${c.detailsMissing} advisory record(s) without details`);
  const mode = c.offline ? ' (offline)' : '';
  const err = c.errors.length ? ` [${c.errors[0]}]` : '';
  return `advisories: INCOMPLETE${mode}: ${why.join(', ')} of ${c.total} package(s)${age}${err}`;
}
