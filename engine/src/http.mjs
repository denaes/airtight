// One JSON request with a timeout and a bounded retry. Throws on failure; the
// callers decide what a failure means for their coverage report.

export async function request(fetchImpl, url, init, { timeoutMs, retries }) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, { ...init, signal: controller.signal });
      if (res.ok) return await res.json();
      lastErr = new Error(`HTTP ${res.status}`);
      if (res.status < 500 && res.status !== 429) break;
    } catch (err) {
      lastErr = err?.name === 'AbortError' ? new Error(`timeout after ${timeoutMs}ms`) : err;
    } finally {
      clearTimeout(timer);
    }
    if (attempt < retries) await new Promise((r) => setTimeout(r, 200));
  }
  throw lastErr || new Error('request failed');
}
