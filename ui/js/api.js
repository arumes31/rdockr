// Fetch wrapper. Auth is the HttpOnly rdockr_api_key cookie set by POST /api/auth.

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

let onUnauthorized = () => {};
export const setUnauthorizedHandler = (f) => { onUnauthorized = f; };

/** api('GET', '/api/x', body?, { headers, raw, signal }) -> parsed JSON, text, or Response when raw. */
export async function api(method, url, body, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  let payload = body;
  if (body !== undefined && !(body instanceof FormData) && typeof body !== 'string') {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const res = await fetch(url, { method, headers, body: payload, credentials: 'same-origin', signal: opts.signal });
  if (!res.ok) {
    const text = await res.text();
    let msg = text || res.statusText;
    try { const j = JSON.parse(text); msg = j.details && j.details !== j.message ? `${j.message}: ${j.details}` : (j.message || msg); } catch { /* not JSON (ServeDir 404, proxy text) */ }
    if (res.status === 401 && !url.startsWith('/api/auth') && !url.startsWith('/api/users/admin/init')) onUnauthorized();
    throw new ApiError(res.status, msg.slice(0, 300));
  }
  if (opts.raw) return res;
  const text = await res.text();
  if (!text) return null;
  try { return JSON.parse(text); } catch { return text; }
}

export const get = (u, o) => api('GET', u, undefined, o);
export const post = (u, b, o) => api('POST', u, b, o);
export const put = (u, b, o) => api('PUT', u, b, o);
export const del = (u, o) => api('DELETE', u, undefined, o);

/** Docker Engine API through the environment proxy. */
export const docker = (env, path) => `/api/endpoints/${env}/docker${path}`;
