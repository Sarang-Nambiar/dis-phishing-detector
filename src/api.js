const API_BASE = 'http://localhost:8000';

export async function analyzeUrl(url) {
  const res = await fetch(`${API_BASE}/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
  });
  if (!res.ok) {
    const detail = await res
      .json()
      .then((body) => body.detail)
      .catch(() => null);
    throw new Error(detail || `Analysis failed (HTTP ${res.status})`);
  }
  return res.json();
}
