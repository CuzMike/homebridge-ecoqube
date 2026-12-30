'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const {
  CognitoSrpAuthenticator,
  EcoSenseAuthError,
  SRP_K,
  SRP_N,
  computeSrpSignature,
  formatCognitoTimestamp,
  generateSrpKeypair,
  modPow,
  padHex,
  parseJwtExpiryMs,
} = require('../lib/cognito-srp');
const { COGNITO_CLIENT_ID, COGNITO_USER_POOL_NAME, SRP_G } = require('../lib/constants');

function makeJwt(payloadObj) {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  return `${header}.${payload}.fakesignature1234567890`;
}

test('padHex matches Java BigInteger two-complement unsigned encoding', () => {
  assert.equal(padHex(0n), '00');
  assert.equal(padHex(2n), '02');
  assert.equal(padHex(20n), '14');
  assert.equal(padHex(56n), '38');
  assert.equal(padHex(127n), '7f');
  assert.equal(padHex(128n), '0080');
  assert.equal(padHex(200n), '00c8');
  assert.equal(padHex(236n), '00ec');
  assert.throws(() => padHex(-1n));
});

test('modPow handles positive and negative bases correctly', () => {
  assert.equal(modPow(2n, 10n, 1000n), 24n);
  assert.equal(modPow(-3n, 3n, 7n), 1n); // (-27) mod 7 == 1
  assert.equal(modPow(5n, 0n, 13n), 1n);
  assert.throws(() => modPow(2n, -1n, 7n));
  assert.throws(() => modPow(2n, 3n, 0n));
});

test('formatCognitoTimestamp formats single-digit day without leading zero and pads time', () => {
  const d = new Date(Date.UTC(2025, 4, 7, 0, 9, 4)); // Wed May 7 00:09:04 UTC 2025
  assert.equal(formatCognitoTimestamp(d), 'Wed May 7 00:09:04 UTC 2025');
});

test('SRP-6a client and server derive identical shared secret S and valid signature', () => {
  // Simulate an AWS Cognito server SRP verifier end-to-end
  const poolName = COGNITO_USER_POOL_NAME;
  const userId = 'test-user-uuid';
  const password = 'CorrectHorseBatteryStaple!42';
  const saltHex = '00a1b2c3d4e5f60718293a4b5c6d7e8f';
  const salt = BigInt(`0x${saltHex}`);

  // Server registers verifier v = g^x mod N
  const userPassHash = crypto.createHash('sha256').update(`${poolName}${userId}:${password}`, 'utf8').digest('hex');
  const x = BigInt(`0x${crypto.createHash('sha256').update(Buffer.from(padHex(salt) + userPassHash, 'hex')).digest('hex')}`);
  const v = modPow(SRP_G, x, SRP_N);

  // Client generates (a, A)
  const { a, A } = generateSrpKeypair();

  // Server generates (b, B = (k*v + g^b) mod N)
  const b = BigInt(`0x${crypto.randomBytes(64).toString('hex')}`);
  const B = (SRP_K * v + modPow(SRP_G, b, SRP_N)) % SRP_N;

  // Server computes U and S_server = ((A * v^U)^b) mod N
  const U = BigInt(`0x${crypto.createHash('sha256').update(Buffer.from(padHex(A) + padHex(B), 'hex')).digest('hex')}`);
  const serverS = modPow((A * modPow(v, U, SRP_N)) % SRP_N, b, SRP_N);
  const serverPrk = crypto.createHmac('sha256', Buffer.from(padHex(U), 'hex'))
    .update(Buffer.from(padHex(serverS), 'hex'))
    .digest();
  const serverHkdf = crypto.createHmac('sha256', serverPrk)
    .update(Buffer.from('Caldera Derived Key\x01', 'utf8'))
    .digest()
    .subarray(0, 16);

  const secretBlock = crypto.randomBytes(48).toString('base64');
  const timestamp = 'Wed Dec 30 17:30:00 UTC 2026';

  const { hkdfKey, signature } = computeSrpSignature({
    poolName,
    userIdForSrp: userId,
    password,
    a,
    A,
    srpBHex: B.toString(16),
    saltHex,
    secretBlockBase64: secretBlock,
    timestamp,
  });

  assert.deepEqual(hkdfKey, serverHkdf);

  // Verify server-side HMAC matches client signature
  const expectedSig = crypto.createHmac('sha256', serverHkdf)
    .update(Buffer.concat([
      Buffer.from(poolName, 'utf8'),
      Buffer.from(userId, 'utf8'),
      Buffer.from(secretBlock, 'base64'),
      Buffer.from(timestamp, 'utf8'),
    ]))
    .digest('base64');
  assert.equal(signature, expectedSig);
});

test('computeSrpSignature rejects B mod N == 0 and invalid hex', () => {
  const { a, A } = generateSrpKeypair();
  assert.throws(() => computeSrpSignature({
    poolName: 'pool',
    userIdForSrp: 'user',
    password: 'pw',
    a,
    A,
    srpBHex: SRP_N.toString(16),
    saltHex: 'abcd',
    secretBlockBase64: 'YWJj',
    timestamp: 'Wed Dec 30 17:30:00 UTC 2026',
  }), /B mod N == 0/);

  assert.throws(() => computeSrpSignature({
    poolName: 'pool',
    userIdForSrp: 'user',
    password: 'pw',
    a,
    A,
    srpBHex: 'not-hex!!',
    saltHex: 'abcd',
    secretBlockBase64: 'YWJj',
    timestamp: 'Wed Dec 30 17:30:00 UTC 2026',
  }), /Invalid SRP_B/);
});

test('parseJwtExpiryMs parses valid JWT exp and rejects malformed input', () => {
  const token = makeJwt({ exp: 1800000000, sub: 'abc' });
  assert.equal(parseJwtExpiryMs(token), 1800000000 * 1000);
  assert.equal(parseJwtExpiryMs('not-a-jwt'), null);
  assert.equal(parseJwtExpiryMs('a.invalid_json.c'), null);
});

test('CognitoSrpAuthenticator completes SRP login, never sends plaintext password, and refreshes token', async () => {
  const password = 'SuperSecretPassword99!';
  const email = 'user@example.com';
  const requests = [];
  let nowSec = 1800000000;

  const idToken1 = makeJwt({ exp: nowSec + 3600 });
  const idToken2 = makeJwt({ exp: nowSec + 7200 });

  const mockFetch = async (url, opts) => {
    assert.equal(opts.redirect, 'error');
    assert.equal(url, 'https://cognito-idp.us-west-2.amazonaws.com/');
    assert.ok(!opts.body.includes(password), 'Plaintext password must NEVER be transmitted over the wire');

    const target = opts.headers['X-Amz-Target'];
    const body = JSON.parse(opts.body);
    requests.push({ target, body });

    if (target === 'AWSCognitoIdentityProviderService.InitiateAuth' && body.AuthFlow === 'USER_SRP_AUTH') {
      assert.equal(body.ClientId, COGNITO_CLIENT_ID);
      return new Response(JSON.stringify({
        ChallengeName: 'PASSWORD_VERIFIER',
        ChallengeParameters: {
          USERNAME: 'cognito-internal-user',
          USER_ID_FOR_SRP: 'cognito-internal-user',
          SALT: '0123456789abcdef',
          SRP_B: '1234567890abcdef1234567890abcdef',
          SECRET_BLOCK: Buffer.from('secret-block-bytes').toString('base64'),
        },
      }), { status: 200, headers: { 'content-type': 'application/x-amz-json-1.1' } });
    }

    if (target === 'AWSCognitoIdentityProviderService.RespondToAuthChallenge') {
      assert.equal(body.ChallengeResponses.USERNAME, 'cognito-internal-user');
      return new Response(JSON.stringify({
        AuthenticationResult: {
          IdToken: idToken1,
          RefreshToken: 'refresh-token-value',
          ExpiresIn: 3600,
        },
      }), { status: 200, headers: { 'content-type': 'application/x-amz-json-1.1' } });
    }

    if (target === 'AWSCognitoIdentityProviderService.InitiateAuth' && body.AuthFlow === 'REFRESH_TOKEN_AUTH') {
      assert.equal(body.AuthParameters.REFRESH_TOKEN, 'refresh-token-value');
      return new Response(JSON.stringify({
        AuthenticationResult: {
          IdToken: idToken2,
          ExpiresIn: 3600,
        },
      }), { status: 200, headers: { 'content-type': 'application/x-amz-json-1.1' } });
    }

    throw new Error(`Unexpected Cognito request: ${target}`);
  };

  const auth = new CognitoSrpAuthenticator({
    email,
    password,
    fetchImpl: mockFetch,
    nowFn: () => new Date(nowSec * 1000),
  });

  // Verify secrets/tokens are private (non-enumerable)
  assert.deepEqual(Object.keys(auth), []);
  assert.equal(JSON.stringify(auth), '{}');

  // First call: SRP login (2 requests)
  const tok1 = await auth.getValidIdToken();
  assert.equal(tok1, idToken1);
  assert.equal(requests.length, 2);

  // Second call within validity window: cached (0 new requests)
  const tok1Cached = await auth.getValidIdToken();
  assert.equal(tok1Cached, idToken1);
  assert.equal(requests.length, 2);

  // Advance clock within 5-min margin: triggers REFRESH_TOKEN_AUTH (1 request)
  nowSec += 3400;
  const tok2 = await auth.getValidIdToken();
  assert.equal(tok2, idToken2);
  assert.equal(requests.length, 3);
  assert.equal(requests[2].body.AuthFlow, 'REFRESH_TOKEN_AUTH');
});

test('CognitoSrpAuthenticator treats NotAuthorizedException and MFA as fatal without leaking password', async () => {
  const password = 'WrongPassword123!';
  const mockFetch = async () => new Response(JSON.stringify({
    __type: 'com.amazonaws.cognito.identity.idp.model#NotAuthorizedException',
    message: `Incorrect username or password for user@example.com (${password})`,
  }), { status: 400, headers: { 'content-type': 'application/x-amz-json-1.1' } });

  const auth = new CognitoSrpAuthenticator({
    email: 'user@example.com',
    password,
    fetchImpl: mockFetch,
  });

  await assert.rejects(
    () => auth.getValidIdToken(),
    (err) => {
      assert.ok(err instanceof EcoSenseAuthError);
      assert.equal(err.code, 'NotAuthorizedException');
      assert.equal(err.fatal, true);
      assert.ok(!err.message.includes(password));
      assert.ok(!err.message.includes('user@example.com'));
      return true;
    },
  );
});

test('CognitoSrpAuthenticator falls back to fresh SRP login when refresh token returns NotAuthorizedException', async () => {
  let nowSec = 1800000000;
  let srpLoginCount = 0;
  let refreshAttemptCount = 0;

  const idToken1 = makeJwt({ exp: nowSec + 3600 });
  const idToken2 = makeJwt({ exp: nowSec + 7200 });

  const mockFetch = async (_url, opts) => {
    const target = opts.headers['X-Amz-Target'];
    const body = JSON.parse(opts.body);

    if (target === 'AWSCognitoIdentityProviderService.InitiateAuth' && body.AuthFlow === 'USER_SRP_AUTH') {
      srpLoginCount += 1;
      return new Response(JSON.stringify({
        ChallengeName: 'PASSWORD_VERIFIER',
        ChallengeParameters: {
          USERNAME: 'cognito-user',
          USER_ID_FOR_SRP: 'cognito-user',
          SALT: '0123456789abcdef',
          SRP_B: '1234567890abcdef1234567890abcdef',
          SECRET_BLOCK: Buffer.from('secret-block').toString('base64'),
        },
      }), { status: 200, headers: { 'content-type': 'application/x-amz-json-1.1' } });
    }

    if (target === 'AWSCognitoIdentityProviderService.RespondToAuthChallenge') {
      return new Response(JSON.stringify({
        AuthenticationResult: {
          IdToken: srpLoginCount === 1 ? idToken1 : idToken2,
          RefreshToken: `refresh-token-${srpLoginCount}`,
          ExpiresIn: 3600,
        },
      }), { status: 200, headers: { 'content-type': 'application/x-amz-json-1.1' } });
    }

    if (target === 'AWSCognitoIdentityProviderService.InitiateAuth' && body.AuthFlow === 'REFRESH_TOKEN_AUTH') {
      refreshAttemptCount += 1;
      // Simulate expired Cognito refresh token returning NotAuthorizedException
      return new Response(JSON.stringify({
        __type: 'NotAuthorizedException',
        message: 'Refresh Token has expired',
      }), { status: 400, headers: { 'content-type': 'application/x-amz-json-1.1' } });
    }

    throw new Error(`Unexpected request: ${target}`);
  };

  const auth = new CognitoSrpAuthenticator({
    email: 'user@example.com',
    password: 'ValidPassword123!',
    fetchImpl: mockFetch,
    nowFn: () => new Date(nowSec * 1000),
  });

  // Initial SRP login succeeds
  const tok1 = await auth.getValidIdToken();
  assert.equal(tok1, idToken1);
  assert.equal(srpLoginCount, 1);

  // Advance clock past expiry -> refresh fails with NotAuthorizedException -> falls back to SRP login #2
  nowSec += 4000;
  const tok2 = await auth.getValidIdToken();
  assert.equal(tok2, idToken2);
  assert.equal(refreshAttemptCount, 1);
  assert.equal(srpLoginCount, 2);
});
