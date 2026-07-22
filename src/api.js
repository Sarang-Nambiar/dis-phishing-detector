export async function analyzeUrl(url) {
	const res = await fetch(`${import.meta.env.BACKEND_API_BASE ? import.meta.env.BACKEND_API_BASE : 'http://0.0.0.0:8000'}/analyze`, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ url }),
	});
	if (!res.ok) {
		const detail = await res
			.json()
			.then((body) => body.detail)
			.catch(() => null);
		throw new Error(detail || `Analysis failed (HTTP ${res.status})`);
	}
	console.log(res)
	return res.json();
}
