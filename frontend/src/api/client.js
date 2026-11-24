/**
 * Centralized API client for SecurePulse backend (/api/v1).
 */

const API_BASE_URL = (import.meta.env?.VITE_API_BASE_URL || 'http://localhost:8000/api/v1').replace(/\/+$/, '');

// In-memory token storage (never written to localStorage, sessionStorage, or window)
let currentAccessToken = null;
let onUnauthorizedHandler = null;
let isHandling401 = false;

export function setAuthToken(token) {
  currentAccessToken = token || null;
}

export function getAuthToken() {
  return currentAccessToken;
}

export function setOnUnauthorized(handler) {
  onUnauthorizedHandler = handler;
}

export class ApiError extends Error {
  constructor(message, status = null, details = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.details = details;
  }
}

/**
 * Generic fetch wrapper with sanitized error handling, auth injection, and JSON parsing.
 */
async function request(endpoint, options = {}) {
  const url = `${API_BASE_URL}${endpoint.startsWith('/') ? endpoint : `/${endpoint}`}`;
  
  // Capture the exact token actively attached to this specific request's Authorization header
  const requestToken = currentAccessToken;
  const authHeaders = requestToken ? { Authorization: `Bearer ${requestToken}` } : {};

  const config = {
    headers: {
      'Content-Type': 'application/json',
      ...authHeaders,
      ...(options.headers || {}),
    },
    ...options,
  };

  let response;
  try {
    response = await fetch(url, config);
  } catch (err) {
    throw new ApiError('Unable to connect to SecurePulse backend. Please check network or backend status.', null, err.message);
  }

  let data = null;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  }

  if (!response.ok) {
    // Handle HTTP 401 Unauthorized globally for protected requests
    // Exclude /auth/login so bad credential attempts don't trigger redundant logout cascades
    // Only trigger auto-logout when:
    // 1. The request used an authenticated token (requestToken is truthy)
    // 2. The captured requestToken still equals the currently active token
    // 3. The endpoint is not the login endpoint
    if (
      response.status === 401 &&
      !endpoint.includes('/auth/login') &&
      requestToken &&
      currentAccessToken === requestToken
    ) {
      if (!isHandling401) {
        isHandling401 = true;
        currentAccessToken = null;
        try {
          if (typeof onUnauthorizedHandler === 'function') {
            onUnauthorizedHandler();
          }
        } finally {
          // Debounce / reset handling flag shortly after
          setTimeout(() => {
            isHandling401 = false;
          }, 300);
        }
      }
    }

    const errorMsg = (data && (data.detail || data.message))
      ? (typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail))
      : `Request failed with status ${response.status} (${response.statusText || 'Error'})`;
    throw new ApiError(errorMsg, response.status, data);
  }

  return data;
}

/**
 * Authentication APIs
 */
export async function loginApi(username, password) {
  return request('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  });
}

export async function getCurrentUserApi() {
  return request('/auth/me');
}

/**
 * Health Check API
 */
export async function getHealth() {
  return request('/health');
}

/**
 * Repository APIs
 */
export async function getRepositories() {
  return request('/repositories');
}

export async function createRepository(githubUrl) {
  return request('/repositories', {
    method: 'POST',
    body: JSON.stringify({ github_url: githubUrl }),
  });
}

export async function getRepository(repositoryId) {
  return request(`/repositories/${repositoryId}`);
}

/**
 * Scan APIs
 */
export async function listScans({ repositoryId = null, status = null } = {}) {
  const params = new URLSearchParams();
  if (repositoryId !== null && repositoryId !== undefined) {
    params.append('repository_id', repositoryId);
  }
  if (status) {
    params.append('status', status);
  }
  const queryStr = params.toString();
  return request(`/scans${queryStr ? `?${queryStr}` : ''}`);
}

export async function getScan(scanId) {
  return request(`/scans/${scanId}`);
}

export async function getScanSummary(scanId) {
  return request(`/scans/${scanId}/summary`);
}

export async function getScanFindings(scanId, { severity = null, limit = 100, offset = 0 } = {}) {
  const params = new URLSearchParams();
  if (severity) {
    params.append('severity', severity);
  }
  if (limit) {
    params.append('limit', limit);
  }
  if (offset) {
    params.append('offset', offset);
  }
  const queryStr = params.toString();
  return request(`/scans/${scanId}/findings${queryStr ? `?${queryStr}` : ''}`);
}

export async function triggerScan(repositoryId, { triggerImmediately = true } = {}) {
  return request(`/repositories/${repositoryId}/scans`, {
    method: 'POST',
    body: JSON.stringify({ trigger_immediately: triggerImmediately }),
  });
}

export { API_BASE_URL };

