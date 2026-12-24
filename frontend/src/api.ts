export function getApiKey(): string {
  return sessionStorage.getItem('guardrail_api_key') || '';
}

export function setApiKey(key: string): void {
  if (key.trim()) sessionStorage.setItem('guardrail_api_key', key.trim());
  else sessionStorage.removeItem('guardrail_api_key');
}

export async function apiFetch<T = any>(url: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(init?.headers as Record<string, string> | undefined),
  };
  const key = getApiKey();
  if (key) headers['X-API-Key'] = key;

  const res = await fetch(url, { ...init, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data as T;
}
