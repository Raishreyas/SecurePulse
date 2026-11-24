import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import {
  setAuthToken,
  getAuthToken,
  setOnUnauthorized,
  ApiError,
  getRepositories,
  loginApi,
} from './client.js';

const originalFetch = global.fetch;

afterEach(() => {
  global.fetch = originalFetch;
  setAuthToken(null);
  setOnUnauthorized(null);
});

function createMockResponse({ ok = true, status = 200, statusText = 'OK', json = null } = {}) {
  return {
    ok,
    status,
    statusText,
    headers: {
      get: (h) => (h.toLowerCase() === 'content-type' ? 'application/json' : null),
    },
    json: async () => json,
  };
}

test('client in-memory auth token management', () => {
  // Initially null
  setAuthToken(null);
  assert.equal(getAuthToken(), null);

  // Set active token
  setAuthToken('mock.jwt.token');
  assert.equal(getAuthToken(), 'mock.jwt.token');

  // Clear token on logout
  setAuthToken(null);
  assert.equal(getAuthToken(), null);
});

test('client 401 callback registration and invocation', () => {
  let called = false;
  setOnUnauthorized(() => {
    called = true;
  });

  // Verify handler can be attached and removed cleanly
  setAuthToken('token-123');
  assert.equal(called, false);

  setOnUnauthorized(null);
});

test('ApiError captures status and details correctly', () => {
  const err = new ApiError('Unauthorized request', 401, { detail: 'Token expired' });
  assert.equal(err.name, 'ApiError');
  assert.equal(err.status, 401);
  assert.equal(err.message, 'Unauthorized request');
  assert.deepEqual(err.details, { detail: 'Token expired' });
});

test('protected request attaches current Bearer token', async () => {
  let capturedHeaders = null;
  global.fetch = async (url, config) => {
    capturedHeaders = config.headers;
    return createMockResponse({ ok: true, status: 200, json: [] });
  };

  setAuthToken('bearer-token-xyz');
  const result = await getRepositories();

  assert.deepEqual(result, []);
  assert.equal(capturedHeaders['Authorization'], 'Bearer bearer-token-xyz');
});

test('stale request with T1 returning 401 after active token rotated to T2 does not clear T2 or trigger logout', async () => {
  let unauthorizedCalled = false;
  setOnUnauthorized(() => {
    unauthorizedCalled = true;
  });

  // Session begins with Token T1
  setAuthToken('token-T1');

  global.fetch = async () => {
    // While request is in transit, simulated re-login rotates active token to T2
    setAuthToken('token-T2');
    return createMockResponse({
      ok: false,
      status: 401,
      statusText: 'Unauthorized',
      json: { detail: 'Token expired' },
    });
  };

  await assert.rejects(
    async () => {
      await getRepositories();
    },
    (err) => {
      assert(err instanceof ApiError);
      assert.equal(err.status, 401);
      return true;
    }
  );

  // Assert T2 remained active and was not cleared by stale T1 401 response
  assert.equal(getAuthToken(), 'token-T2');
  assert.equal(unauthorizedCalled, false);
});

test('request using active token returning 401 clears token and triggers logout callback', async () => {
  let unauthorizedCalled = false;
  setOnUnauthorized(() => {
    unauthorizedCalled = true;
  });

  setAuthToken('active-token-123');

  global.fetch = async () => {
    return createMockResponse({
      ok: false,
      status: 401,
      statusText: 'Unauthorized',
      json: { detail: 'Signature expired' },
    });
  };

  await assert.rejects(
    async () => {
      await getRepositories();
    },
    (err) => {
      assert(err instanceof ApiError);
      assert.equal(err.status, 401);
      return true;
    }
  );

  // Active token must be cleared and callback invoked
  assert.equal(getAuthToken(), null);
  assert.equal(unauthorizedCalled, true);
});

test('login endpoint returning 401 does not trigger global logout callback', async () => {
  let unauthorizedCalled = false;
  setOnUnauthorized(() => {
    unauthorizedCalled = true;
  });

  setAuthToken('pre-existing-token');

  global.fetch = async () => {
    return createMockResponse({
      ok: false,
      status: 401,
      statusText: 'Unauthorized',
      json: { detail: 'Incorrect username or password' },
    });
  };

  await assert.rejects(
    async () => {
      await loginApi('admin', 'wrong-password');
    },
    (err) => {
      assert(err instanceof ApiError);
      assert.equal(err.status, 401);
      return true;
    }
  );

  // Login failure must not invoke unauthorized handler or clear token
  assert.equal(unauthorizedCalled, false);
  assert.equal(getAuthToken(), 'pre-existing-token');
});

test('HTTP 403 Forbidden does not clear active token or trigger unauthorized callback', async () => {
  let unauthorizedCalled = false;
  setOnUnauthorized(() => {
    unauthorizedCalled = true;
  });

  setAuthToken('valid-active-token');

  global.fetch = async () => {
    return createMockResponse({
      ok: false,
      status: 403,
      statusText: 'Forbidden',
      json: { detail: 'Administrator role required' },
    });
  };

  await assert.rejects(
    async () => {
      await getRepositories();
    },
    (err) => {
      assert(err instanceof ApiError);
      assert.equal(err.status, 403);
      return true;
    }
  );

  // 403 must leave active token and session intact
  assert.equal(getAuthToken(), 'valid-active-token');
  assert.equal(unauthorizedCalled, false);
});

