// A recorded-style fake of the three services airtight talks to: OSV (batch +
// per-advisory), EPSS and the CISA KEV catalog. Tests never touch the network.
//
// The shapes follow the real responses: querybatch returns only {id, modified}
// and pages with next_page_token; /v1/vulns/{id} returns the full record.

export const LODASH_VULN = {
  id: 'GHSA-35jh-r3h4-6jhm',
  summary: 'Command Injection in lodash',
  details: 'lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.',
  aliases: ['CVE-2021-23337'],
  published: '2021-05-06T16:05:51Z',
  database_specific: { severity: 'HIGH', cwe_ids: ['CWE-77', 'CWE-94'] },
  references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23337' }],
  affected: [{
    package: { name: 'lodash', ecosystem: 'npm' },
    ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
  }],
};

// Two release lines: the fix that applies to 4.x is 4.17.19, not the first listed.
export const MULTI_LINE_VULN = {
  id: 'GHSA-multi-line-0001',
  summary: 'Prototype pollution',
  aliases: ['CVE-2020-8203'],
  database_specific: { severity: 'HIGH' },
  affected: [{
    package: { name: 'lodash', ecosystem: 'npm' },
    ranges: [
      { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '3.10.2' }] },
      { type: 'SEMVER', events: [{ introduced: '4.0.0' }, { fixed: '4.17.19' }] },
    ],
  }],
};

// Severity only as a CVSS vector, the usual shape outside GHSA.
export const VECTOR_ONLY_VULN = {
  id: 'PYSEC-2024-0001',
  summary: 'Request smuggling',
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
  affected: [{ package: { name: 'requests', ecosystem: 'PyPI' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.32.0' }] }] }],
};

/**
 * @param {object} cfg
 *   batch:   { 'name@version': ['ID', ...] | { ids: [...], pages: [[...],[...]] } }
 *   vulns:   { ID: fullRecord }
 *   epss:    { 'CVE-...': 0.42 }
 *   kev:     ['CVE-...']
 *   failOsv: true to make every OSV call fail
 *   failEnrich: true to make EPSS/KEV fail
 *   eol:     { 'nodejs': [cycle, ...] } served by endoflife.date; other products 404
 *   failEol: true to make endoflife.date fail
 *   flaky:   number of initial OSV calls that fail before succeeding
 */
export function fakeFetch(cfg = {}) {
  const calls = { batch: [], vuln: [], epss: [], kev: 0 };
  let failures = cfg.flaky || 0;

  const json = (body) => ({ ok: true, status: 200, json: async () => body });
  const fail = () => { throw new Error('getaddrinfo ENOTFOUND'); };

  const impl = async (url, init = {}) => {
    const u = String(url);
    if (u.includes('api.osv.dev')) {
      if (cfg.failOsv) fail();
      if (failures > 0) { failures -= 1; fail(); }
      if (u.endsWith('/v1/querybatch')) {
        const body = JSON.parse(init.body);
        calls.batch.push(body.queries);
        return json({
          results: body.queries.map((q) => {
            const entry = (cfg.batch || {})[`${q.package.name}@${q.version}`];
            if (!entry) return {};
            const ids = Array.isArray(entry) ? entry : entry.ids;
            const pages = Array.isArray(entry) ? null : entry.pages;
            if (!pages) return { vulns: ids.map((id) => ({ id, modified: '2026-01-01T00:00:00Z' })) };
            const n = q.page_token ? Number(q.page_token) : 0;
            const here = n === 0 ? ids : pages[n - 1];
            return {
              vulns: here.map((id) => ({ id, modified: '2026-01-01T00:00:00Z' })),
              ...(n < pages.length ? { next_page_token: String(n + 1) } : {}),
            };
          }),
        });
      }
      const id = decodeURIComponent(u.split('/v1/vulns/')[1]);
      calls.vuln.push(id);
      const v = (cfg.vulns || {})[id];
      if (!v) return { ok: false, status: 404, json: async () => ({}) };
      return json(v);
    }
    if (u.includes('endoflife.date')) {
      if (cfg.failEol) fail();
      calls.eol = calls.eol || [];
      const product = decodeURIComponent(u.split('/api/')[1].replace(/\.json$/, ''));
      calls.eol.push(product);
      const data = (cfg.eol || {})[product];
      if (!data) return { ok: false, status: 404, json: async () => ({}) };
      return json(data);
    }
    if (u.includes('api.first.org')) {
      if (cfg.failEnrich) fail();
      const cves = new URL(u).searchParams.get('cve').split(',');
      calls.epss.push(cves);
      return json({ data: cves.filter((c) => c in (cfg.epss || {})).map((c) => ({ cve: c, epss: String(cfg.epss[c]), percentile: '0.9', date: '2026-12-12' })) });
    }
    if (u.includes('known_exploited_vulnerabilities')) {
      if (cfg.failEnrich) fail();
      calls.kev += 1;
      return json({ vulnerabilities: (cfg.kev || []).map((c) => ({ cveID: c, dueDate: '2026-12-20', knownRansomwareCampaignUse: 'Unknown' })) });
    }
    throw new Error(`unexpected URL ${u}`);
  };
  impl.calls = calls;
  return impl;
}

// A few release lines as endoflife.date serves them, dated around the test clock
// (2026-12-12): Node 18 ended, 20 ends soon, 22 fine; EKS 1.28 ended, 1.29 in
// extended support, 1.35 current; RDS PostgreSQL 13 in extended support.
export const EOL_FIXTURE = {
  nodejs: [
    { cycle: '22', eol: '2028-04-30', latest: '22.24.0', lts: '2024-10-29' },
    { cycle: '20', eol: '2027-01-15', latest: '20.20.1', lts: '2023-10-24' },
    { cycle: '18', eol: '2025-04-30', latest: '18.20.8', lts: '2022-10-25' },
  ],
  'amazon-eks': [
    { cycle: '1.35', eol: '2027-04-01', latest: '1.35-eks-3', extendedSupport: '2028-04-01' },
    { cycle: '1.29', eol: '2025-03-23', latest: '1.29-eks-40', extendedSupport: '2027-03-23' },
    { cycle: '1.28', eol: '2024-11-26', latest: '1.28-eks-50', extendedSupport: '2026-11-26' },
  ],
  'amazon-rds-postgresql': [
    { cycle: '17', eol: '2030-02-28', latest: '17.12', extendedSupport: '2033-02-28' },
    { cycle: '15', eol: '2028-02-29', latest: '15.14', extendedSupport: '2031-02-28' },
    { cycle: '13', eol: '2026-02-28', latest: '13.23', extendedSupport: '2029-02-28' },
  ],
  'amazon-opensearch': [
    { cycle: '2.19', eol: false, extendedSupport: true },
  ],
};

export const AIRFLOW_AND_LAMBDA_EOL = {
  'apache-airflow': [
    { cycle: '3.1', eol: false, latest: '3.1.9' },
    { cycle: '2.10', eol: '2026-04-22', latest: '2.10.5' },
  ],
  'aws-lambda': [
    { cycle: 'nodejs22.x', eol: '2029-08-31', support: '2029-05-30' },
    { cycle: 'nodejs20.x', eol: '2027-08-31', support: '2026-04-30' },
    { cycle: 'nodejs18.x', eol: '2027-08-31', support: '2025-09-01' },
    { cycle: 'nodejs16.x', eol: '2026-06-30', support: '2024-06-12' },
    { cycle: 'python3.12', eol: '2029-01-10', support: '2028-10-31' },
    { cycle: 'python3.9', eol: '2027-08-31', support: '2025-12-15' },
  ],
  redis: [
    { cycle: '7.4', eol: '2029-11-30', latest: '7.4.8' },
    { cycle: '7.2', eol: '2027-02-28', latest: '7.2.13' },
  ],
  'amazon-aurora-postgresql': [
    { cycle: '17', eol: '2030-02-28', latest: '17.9' },
  ],
  postgresql: [{ cycle: '17', eol: '2029-11-08', latest: '17.12' }],
};
