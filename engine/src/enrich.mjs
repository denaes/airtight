// Exploitability enrichment for ranking: EPSS (likelihood of exploitation in
// the next 30 days, api.first.org) and the CISA Known Exploited
// Vulnerabilities catalog. Both are cached with the time they were fetched.
//
// Only CVE identifiers leave the machine, never package names, paths or any
// other project detail. A failed fetch is reported through `status`, never
// silently treated as "not exploited".

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { request } from './http.mjs';

const EPSS_URL = 'https://api.first.org/data/v1/epss';
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_CHUNK = 50;
// EPSS is recomputed daily. KEV changes whenever CISA adds an entry, and "added
// to KEV" is the signal that most changes what to do first, so it is kept as
// fresh as the advisory data itself.
export const EPSS_MAX_AGE_MS = 24 * 60 * 60 * 1000;
export const KEV_MAX_AGE_MS = 6 * 60 * 60 * 1000;

function cachePath(cacheDir) {
  if (!cacheDir) return join(process.cwd(), '.airtight', 'cache', 'enrich.json');
  if (cacheDir.endsWith('.json')) return resolve(cacheDir);
  return join(resolve(cacheDir), 'enrich.json');
}

function load(file) {
  try {
    if (existsSync(file)) {
      const d = JSON.parse(readFileSync(file, 'utf8'));
      if (d && typeof d === 'object') return d;
    }
  } catch { /* corrupt cache: start over */ }
  return {};
}

/**
 * @returns {{ kev: Map<string, object>, epss: Map<string, {score:number, percentile:number}>, status: object }}
 * status = { kev: 'fresh'|'stale'|'unavailable', epss: 'fresh'|'partial'|'unavailable',
 *            kevFetchedAt, errors }
 */
export async function enrichCves(cves, {
  cacheDir, offline = false, timeoutMs = 15000, retries = 1,
  kevMaxAgeMs = KEV_MAX_AGE_MS, epssMaxAgeMs = EPSS_MAX_AGE_MS, fetchImpl, now = Date.now,
} = {}) {
  const doFetch = fetchImpl || ((...a) => globalThis.fetch(...a));
  const net = { timeoutMs, retries };
  const file = cachePath(cacheDir);
  const cache = load(file);
  const t = now();
  let dirty = false;
  const errors = [];
  const note = (e) => { const m = String(e?.message || e); if (!errors.includes(m) && errors.length < 5) errors.push(m); };
  const status = { kev: 'unavailable', epss: 'unavailable', kevFetchedAt: null, errors };

  // ---- KEV ---------------------------------------------------------------
  let kevEntry = cache.kev && typeof cache.kev === 'object' ? cache.kev : null;
  const kevFresh = kevEntry && t - kevEntry.fetchedAt <= kevMaxAgeMs;
  if (!kevFresh && !offline) {
    try {
      const data = await request(doFetch, KEV_URL, { method: 'GET' }, net);
      if (!Array.isArray(data?.vulnerabilities)) throw new Error('malformed KEV catalog');
      const entries = {};
      for (const v of data.vulnerabilities) {
        if (v?.cveID) entries[v.cveID] = { dueDate: v.dueDate || null, ransomware: v.knownRansomwareCampaignUse === 'Known' };
      }
      kevEntry = { fetchedAt: t, entries };
      cache.kev = kevEntry;
      dirty = true;
      status.kev = 'fresh';
    } catch (err) {
      note(`KEV: ${err.message || err}`);
    }
  } else if (kevFresh) {
    status.kev = 'fresh';
  }
  if (status.kev === 'unavailable' && kevEntry?.entries) status.kev = 'stale';
  status.kevFetchedAt = kevEntry?.fetchedAt ? new Date(kevEntry.fetchedAt).toISOString() : null;
  const kev = new Map(Object.entries(kevEntry?.entries || {}));

  // ---- EPSS --------------------------------------------------------------
  const wanted = [...new Set((cves || []).filter(Boolean))];
  cache.epss = cache.epss && typeof cache.epss === 'object' ? cache.epss : {};
  const missing = wanted.filter((c) => !(cache.epss[c] && t - cache.epss[c].fetchedAt <= epssMaxAgeMs));
  if (!offline) {
    for (let i = 0; i < missing.length; i += EPSS_CHUNK) {
      const chunk = missing.slice(i, i + EPSS_CHUNK);
      try {
        const data = await request(doFetch, `${EPSS_URL}?cve=${chunk.join(',')}`, { method: 'GET' }, net);
        if (!Array.isArray(data?.data)) throw new Error('malformed EPSS response');
        for (const row of data.data) {
          if (!row?.cve) continue;
          cache.epss[row.cve] = { score: Number(row.epss), percentile: Number(row.percentile), fetchedAt: t };
          dirty = true;
        }
      } catch (err) {
        note(`EPSS: ${err.message || err}`);
      }
    }
  }
  const epss = new Map();
  for (const c of wanted) {
    const e = cache.epss[c];
    if (e && Number.isFinite(e.score)) epss.set(c, { score: e.score, percentile: e.percentile });
  }
  if (wanted.length === 0) status.epss = 'fresh';
  else if (epss.size === wanted.length) status.epss = 'fresh';
  else if (epss.size > 0) status.epss = 'partial';

  if (dirty) {
    try {
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, JSON.stringify(cache), 'utf8');
    } catch { /* fail open */ }
  }
  return { kev, epss, status };
}
