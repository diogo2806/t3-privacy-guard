import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { PrivacyGuardApiError } from './privacyGuardApi';

type ApiModule = typeof import('./privacyGuardApi');

/** The CSRF token is cached at module level; each test gets a module that has not fetched one yet. */
async function freshApi(): Promise<ApiModule> {
  vi.resetModules();
  return import('./privacyGuardApi');
}

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers(headers),
    json: async () => body,
  } as Response;
}

const CSRF = { token: 'csrf-token-1', headerName: 'X-XSRF-TOKEN' };

function requestHeaders(fetchMock: ReturnType<typeof vi.fn>, call: number): Headers {
  return new Headers((fetchMock.mock.calls[call]?.[1] as RequestInit).headers);
}

async function failure(promise: Promise<unknown>): Promise<PrivacyGuardApiError> {
  try { await promise; } catch (cause) { return cause as PrivacyGuardApiError; }
  throw new Error('Expected the request to fail.');
}

afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); });

describe('privacyGuardApi same-origin transport', () => {
  it('keeps browser API calls relative so the proxy in the frontend container forwards them to the backend', async () => {
    const { privacyGuardApi } = await freshApi();
    const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse({ authenticated: false }));
    vi.stubGlobal('fetch', fetchMock);

    await privacyGuardApi.session();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/auth/session');
    const request = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(request.credentials).toBe('same-origin');
    expect(request.signal).toBeInstanceOf(AbortSignal);
  });

  it('reads without asking for a CSRF token', async () => {
    const { privacyGuardApi } = await freshApi();
    const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse([]));
    vi.stubGlobal('fetch', fetchMock);

    await privacyGuardApi.listActions('incident-1');

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(requestHeaders(fetchMock, 0).has('X-XSRF-TOKEN')).toBe(false);
  });
});

describe('privacyGuardApi CSRF token', () => {
  it('sends the token under the header name the server announced, and reuses it', async () => {
    const { privacyGuardApi } = await freshApi();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse(CSRF))
      .mockResolvedValueOnce(jsonResponse({ id: 'decision-1' }))
      .mockResolvedValueOnce(jsonResponse({ id: 'decision-2' }));
    vi.stubGlobal('fetch', fetchMock);

    await privacyGuardApi.evaluate('incident-1', 'action-1');
    await privacyGuardApi.evaluate('incident-1', 'action-2');

    expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
      '/api/auth/csrf',
      '/api/incidents/incident-1/actions/action-1/evaluate',
      '/api/incidents/incident-1/actions/action-2/evaluate',
    ]);
    expect(requestHeaders(fetchMock, 1).get('X-XSRF-TOKEN')).toBe('csrf-token-1');
    expect(requestHeaders(fetchMock, 2).get('X-XSRF-TOKEN')).toBe('csrf-token-1');
  });

  it.each([401, 403])('asks for a new token after a write is answered with %i', async (status) => {
    const { privacyGuardApi } = await freshApi();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse(CSRF))
      .mockResolvedValueOnce(jsonResponse({ title: 'Refused', detail: 'Refused.' }, status))
      .mockResolvedValueOnce(jsonResponse({ token: 'csrf-token-2', headerName: 'X-XSRF-TOKEN' }))
      .mockResolvedValueOnce(jsonResponse({ id: 'decision-1' }));
    vi.stubGlobal('fetch', fetchMock);

    expect((await failure(privacyGuardApi.evaluate('incident-1', 'action-1'))).status).toBe(status);
    await privacyGuardApi.evaluate('incident-1', 'action-1');

    expect(fetchMock.mock.calls[2]?.[0]).toBe('/api/auth/csrf');
    expect(requestHeaders(fetchMock, 3).get('X-XSRF-TOKEN')).toBe('csrf-token-2');
  });

  it('drops the token when the session changes at sign-in', async () => {
    const { privacyGuardApi } = await freshApi();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse(CSRF))
      .mockResolvedValueOnce(jsonResponse({ authenticated: true, username: 'ana' }))
      .mockResolvedValueOnce(jsonResponse({ token: 'csrf-token-2', headerName: 'X-XSRF-TOKEN' }))
      .mockResolvedValueOnce(jsonResponse(undefined, 204));
    vi.stubGlobal('fetch', fetchMock);

    await privacyGuardApi.login({ username: 'ana', password: 'test-value' });
    await privacyGuardApi.logout();

    expect(fetchMock.mock.calls[2]?.[0]).toBe('/api/auth/csrf');
    expect(requestHeaders(fetchMock, 3).get('X-XSRF-TOKEN')).toBe('csrf-token-2');
  });

  it('reports a refused token request without sending the write', async () => {
    const { privacyGuardApi } = await freshApi();
    const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse({ detail: 'Service unavailable.' }, 503));
    vi.stubGlobal('fetch', fetchMock);

    const error = await failure(privacyGuardApi.evaluate('incident-1', 'action-1'));

    expect(error.status).toBe(503);
    expect(error.message).toBe('Service unavailable.');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe('privacyGuardApi errors', () => {
  it('uses the problem detail as the message and keeps the problem title', async () => {
    const { privacyGuardApi, PrivacyGuardApiError: ApiError } = await freshApi();
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(jsonResponse(CSRF))
      .mockResolvedValueOnce(jsonResponse({ title: 'Sensitive prompt rejected', detail: 'The prompt contains a credential literal.' }, 422)));

    const error = await failure(privacyGuardApi.analyzeAgent('prompt'));

    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(422);
    expect(error.kind).toBe('http');
    expect(error.title).toBe('Sensitive prompt rejected');
    expect(error.message).toBe('The prompt contains a credential literal.');
  });

  it('falls back to the status when the error body is not a problem document', async () => {
    const { privacyGuardApi } = await freshApi();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce({
      ok: false, status: 502, headers: new Headers(), json: async () => { throw new SyntaxError('Unexpected token <'); },
    } as unknown as Response));

    const error = await failure(privacyGuardApi.systemStatus());

    expect(error.status).toBe(502);
    expect(error.kind).toBe('http');
    expect(error.message).toBe('Request failed with status 502.');
  });

  it('reads Retry-After from a rate-limited sign-in and ignores values it cannot trust', async () => {
    const { privacyGuardApi } = await freshApi();
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(jsonResponse(CSRF))
      .mockResolvedValueOnce(jsonResponse({ detail: 'Too many attempts.' }, 429, { 'Retry-After': '30' }))
      .mockResolvedValueOnce(jsonResponse({ detail: 'Too many attempts.' }, 429, { 'Retry-After': 'Wed, 21 Oct 2026 07:28:00 GMT' })));

    expect((await failure(privacyGuardApi.login({ username: 'ana', password: 'test-value' }))).retryAfterSeconds).toBe(30);
    expect((await failure(privacyGuardApi.login({ username: 'ana', password: 'test-value' }))).retryAfterSeconds).toBeUndefined();
  });

  it('explains an unreachable server instead of repeating the browser fetch error', async () => {
    const { privacyGuardApi } = await freshApi();
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')));

    const error = await failure(privacyGuardApi.systemStatus());

    expect(error.kind).toBe('network');
    expect(error.status).toBe(0);
    expect(error.message).toMatch(/server could not be reached/i);
    expect(error.message).not.toContain('Failed to fetch');
  });

  it('reports a successful response that is not JSON as unreadable', async () => {
    const { privacyGuardApi } = await freshApi();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce({
      ok: true, status: 200, headers: new Headers(), json: async () => { throw new SyntaxError('Unexpected token <'); },
    } as unknown as Response));

    const error = await failure(privacyGuardApi.systemStatus());

    expect(error.kind).toBe('invalid-response');
    expect(error.message).toMatch(/could not read/i);
  });

  it('returns nothing for an empty successful answer', async () => {
    const { privacyGuardApi } = await freshApi();
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(jsonResponse(CSRF))
      .mockResolvedValueOnce(jsonResponse(undefined, 204)));

    await expect(privacyGuardApi.logout()).resolves.toBeUndefined();
  });
});

describe('privacyGuardApi timeout', () => {
  /** A server that never answers: the request ends only when the client aborts it. */
  function neverAnswers() {
    return vi.fn((_input: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => reject(new DOMException('The operation was aborted.', 'AbortError')));
    }));
  }

  beforeEach(() => { vi.useFakeTimers(); });

  it('cancels a read that takes longer than thirty seconds and says so', async () => {
    const { privacyGuardApi } = await freshApi();
    vi.stubGlobal('fetch', neverAnswers());

    const pending = failure(privacyGuardApi.systemStatus());
    await vi.advanceTimersByTimeAsync(29_999);
    let settled = false;
    void pending.then(() => { settled = true; });
    await vi.advanceTimersByTimeAsync(0);
    expect(settled).toBe(false);

    await vi.advanceTimersByTimeAsync(1);
    const error = await pending;
    expect(error.kind).toBe('timeout');
    expect(error.status).toBe(0);
    expect(error.message).toMatch(/took too long/i);
  });

  it('gives agent analysis the longer limit, because it waits on a model provider', async () => {
    const { privacyGuardApi } = await freshApi();
    const fetchMock = neverAnswers();
    fetchMock.mockResolvedValueOnce(jsonResponse(CSRF));
    vi.stubGlobal('fetch', fetchMock);

    const pending = failure(privacyGuardApi.analyzeAgent('prompt'));
    let settled = false;
    void pending.then(() => { settled = true; });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(settled).toBe(false);

    await vi.advanceTimersByTimeAsync(60_000);
    expect((await pending).kind).toBe('timeout');
  });
});

describe('privacyGuardApi trace id', () => {
  const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

  it('sends a new trace id with every request', async () => {
    const { privacyGuardApi } = await freshApi();
    const fetchMock = vi.fn().mockImplementation(async () => jsonResponse({ authenticated: false }));
    vi.stubGlobal('fetch', fetchMock);

    await privacyGuardApi.session();
    await privacyGuardApi.session();

    const first = requestHeaders(fetchMock, 0).get('X-Trace-Id');
    const second = requestHeaders(fetchMock, 1).get('X-Trace-Id');
    expect(first).toMatch(UUID_V4);
    expect(second).toMatch(UUID_V4);
    expect(first).not.toBe(second);
  });

  it.each([
    ['without randomUUID (page opened over plain HTTP)', { getRandomValues: (bytes: Uint8Array) => { bytes.fill(0xab); return bytes; } }],
    ['without any Web Crypto', undefined],
  ])('still sends a well-formed trace id %s', async (_label, cryptoStub) => {
    const { privacyGuardApi } = await freshApi();
    vi.stubGlobal('crypto', cryptoStub);
    const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse({ authenticated: false }));
    vi.stubGlobal('fetch', fetchMock);

    await privacyGuardApi.session();

    expect(requestHeaders(fetchMock, 0).get('X-Trace-Id')).toMatch(UUID_V4);
  });
});

describe('privacyGuardApi.analyzeAgentInIncident', () => {
  it('posts only the prompt to the existing-incident agent proposal endpoint', async () => {
    const { privacyGuardApi } = await freshApi();
    const analysis = {
      provider: 'openai-compatible', model: 'tool-model',
      incident: { id: 'incident/42', title: 'Incident', severity: 'CRITICAL', summary: 'Synthetic', source: 'test', status: 'OPEN', createdAt: '2026-09-13T00:00:00Z', expiresAt: '2026-09-20T00:00:00Z' },
      action: { id: 'action-2', incidentId: 'incident/42', requestId: 'ai-2', action: 'revoke-credential', resource: 'credential:production-security-api', purpose: 'incident-remediation', host: 'security.example', fields: ['incident_id', 'credential_id', 'reason'], privateRefs: [], status: 'EVALUATED', createdAt: '2026-09-13T00:00:00Z' },
      decision: { id: 'decision-2', actionProposalId: 'action-2', decision: 'ALLOW', reasonCode: 'POLICY_ALLOW', reason: 'Allowed', allowedFields: ['incident_id', 'credential_id', 'reason'], redactedFields: [], allowedPrivateRefs: [], redactedPrivateRefs: [], evaluatedAt: '2026-09-13T00:00:00Z' },
    };
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse(CSRF))
      .mockResolvedValueOnce(jsonResponse(analysis));
    vi.stubGlobal('fetch', fetchMock);

    const result = await privacyGuardApi.analyzeAgentInIncident('incident/42', 'minimum remediation prompt');

    expect(result).toEqual(analysis);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[1]?.[0]).toBe('/api/incidents/incident%2F42/agent-proposals');
    const request = fetchMock.mock.calls[1]?.[1] as RequestInit;
    expect(request.method).toBe('POST');
    expect(new Headers(request.headers).get('Content-Type')).toBe('application/json');
    expect(JSON.parse(String(request.body))).toEqual({ prompt: 'minimum remediation prompt' });
  });
});

describe('privacyGuardApi.businessImpact', () => {
  it('reads the selected aggregate window without sending mutation data', async () => {
    const { privacyGuardApi } = await freshApi();
    const impact = {
      window: '24H', from: '2026-09-13T12:00:00Z', to: '2026-09-14T12:00:00Z', retentionLimited: false,
      evaluatedActions: 4, deniedBeforeEgress: 1, minimizedDecisions: 1, redactedNormalFieldNames: 2, redactedPrivateRefs: 0,
      humanAuthorizedRemediations: 2, verifiedCompleted: 1, unverified: 1, failed: 0, finalizedExecutions: 2,
      blockedRatePct: 25, verifiedCompletionRatePct: 50, medianDecisionMs: 420, medianVerifiedOutcomeMs: 3100,
    };
    const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse(impact));
    vi.stubGlobal('fetch', fetchMock);

    const result = await privacyGuardApi.businessImpact('24h');

    expect(result).toEqual(impact);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/business-impact?window=24h');
    const request = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(request.method).toBe('GET');
    expect(request.body).toBeUndefined();
  });
});
