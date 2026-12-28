const API_BASE = import.meta.env.VITE_API_URL || "";

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  me: () => request<{ user: { id: string; email: string; name: string; provider?: string | null; avatarUrl?: string | null } }>('/api/auth/me'),
  authProviders: () =>
    request<{ google: boolean; github: boolean; callbackUrls: { google: string; github: string } }>('/api/auth/providers'),
  logout: () => request<{ loggedOut: boolean }>('/api/auth/logout', { method: 'POST' }),
  dashboard: () => request<any>('/api/dashboard'),
  scanUrl: (url: string, checkRedirects = false) =>
    request<any>('/api/scan', {
      method: 'POST',
      body: JSON.stringify({ url, checkRedirects }),
    }),
  listScans: () => request<{ scans: any[] }>('/api/scans'),
  getIpIntel: () => request<{ ips: any[] }>('/api/ip-intel'),
  getTimelines: () => request<{ domains: any[]; timelines: any[] }>('/api/timeline'),
  getSettings: () => request<{ settings: any }>('/api/settings'),
  saveSettings: (payload: Record<string, unknown>) =>
    request<{ settings: any; saved: boolean }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
};
