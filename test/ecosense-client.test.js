'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { EcoSenseClient, EcoSenseApiError } = require('../lib/ecosense-client');

test('EcoSenseClient enforces redirect=error, retries once on 401, and deduplicates in-flight calls', async () => {
  let tokenCounter = 0;
  let clearedCount = 0;
  const fakeAuth = {
    async getValidIdToken() {
      tokenCounter += 1;
      return `token-${tokenCounter}`;
    },
    clearSession() {
      clearedCount += 1;
    },
  };

  let httpCalls = 0;
  const mockFetch = async (url, opts) => {
    httpCalls += 1;
    assert.equal(opts.redirect, 'error');
    assert.ok(url.startsWith('https://api.cloud.ecosense.io/api/v1/device?email='));

    if (httpCalls === 1) {
      assert.equal(opts.headers.Authorization, 'Bearer token-1');
      return new Response('Unauthorized', { status: 401, headers: { 'content-type': 'text/plain' } });
    }
    assert.equal(opts.headers.Authorization, 'Bearer token-2');
    return new Response(JSON.stringify([
      {
        serial_number: 'EQ-1001',
        device_name: 'Basement',
        radon_level: 74,
        fw_version: '2.1.0',
        last_radon_update_time: '2026-12-30T17:25:00',
        email: 'user@example.com',
        wifi_name: 'SecretSSID',
      },
    ]), { status: 200, headers: { 'content-type': 'application/json' } });
  };

  const client = new EcoSenseClient({
    email: 'user@example.com',
    password: 'unused-when-mock-auth',
    authenticator: fakeAuth,
    fetchImpl: mockFetch,
  });

  // Verify credentials/auth are private (non-enumerable)
  assert.deepEqual(Object.keys(client), []);

  // Concurrent calls share the same single-flight request
  const [resA, resB] = await Promise.all([client.getDevices(), client.getDevices()]);
  assert.equal(httpCalls, 2); // 1 failed 401 + 1 re-auth success
  assert.equal(clearedCount, 1);
  assert.deepEqual(resA, resB);
  assert.equal(resA.length, 1);
  assert.equal(resA[0].serialNumber, 'EQ-1001');
  assert.equal(resA[0].radonBq, 74);
  assert.equal('wifi_name' in resA[0], false);
  assert.equal('email' in resA[0], false);
});

test('EcoSenseClient does not infinite-loop on repeated 401 errors', async () => {
  const fakeAuth = {
    async getValidIdToken() {
      return 'tok';
    },
    clearSession() {},
  };
  let calls = 0;
  const mockFetch = async () => {
    calls += 1;
    return new Response('Unauthorized', { status: 401 });
  };

  const client = new EcoSenseClient({
    email: 'user@example.com',
    password: 'pw',
    authenticator: fakeAuth,
    fetchImpl: mockFetch,
  });

  await assert.rejects(() => client.getDevices(), (err) => {
    assert.ok(err instanceof EcoSenseApiError);
    assert.equal(err.status, 401);
    return true;
  });
  assert.equal(calls, 2);
});
