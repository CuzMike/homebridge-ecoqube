'use strict';

const crypto = require('node:crypto');
const {
  COGNITO_CLIENT_ID,
  COGNITO_ENDPOINT,
  COGNITO_USER_POOL_NAME,
  FATAL_AUTH_ERROR_CODES,
  HTTP_TIMEOUT_MS,
  MAX_COGNITO_RESPONSE_BYTES,
  SRP_G,
  SRP_HKDF_INFO,
  SRP_N_HEX,
  TOKEN_REFRESH_MARGIN_MS,
} = require('./constants');
const { assertPinnedHttpsUrl, readBoundedJson, redactForLog } = require('./security');

const SRP_N = BigInt(`0x${SRP_N_HEX}`);
const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const WEEK_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/;
const BASE64_RE = /^[A-Za-z0-9+/_-]+={0,2}$/;

class EcoSenseAuthError extends Error {
  /**
   * @param {string} message
   * @param {string} code
   * @param {boolean} [fatal]
   */
  constructor(message, code, fatal = FATAL_AUTH_ERROR_CODES.has(code)) {
    super(message);
    this.name = 'EcoSenseAuthError';
    this.code = code;
    this.fatal = fatal;
  }
}

/**
 * Modular exponentiation (base^exp mod mod) over native BigInt.
 * Safely normalizes negative bases into [0, mod).
 *
 * @param {bigint} base
 * @param {bigint} exponent
 * @param {bigint} modulus
 * @returns {bigint}
 */
function modPow(base, exponent, modulus) {
  if (modulus <= 0n) {
    throw new Error('Modulus must be positive');
  }
  if (exponent < 0n) {
    throw new Error('Exponent must be non-negative');
  }
  let result = 1n;
  let b = ((base % modulus) + modulus) % modulus;
  let e = exponent;

  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % modulus;
    }
    e >>= 1n;
    b = (b * b) % modulus;
  }
  return result;
}

/**
 * Encodes a non-negative BigInt as an unambiguous even-length hex string
 * matching Java BigInteger.toByteArray() / Amazon Cognito padHex().
 *
 * @param {bigint} value
 * @returns {string}
 */
function padHex(value) {
  if (value < 0n) {
    throw new Error('padHex requires a non-negative BigInt');
  }
  let hex = value.toString(16);
  if (hex.length % 2 !== 0) {
    hex = `0${hex}`;
  }
  if (/^[89a-f]/i.test(hex)) {
    hex = `00${hex}`;
  }
  return hex;
}

/**
 * @param {string} hexStr
 * @returns {string}
 */
function sha256HexFromHex(hexStr) {
  return crypto.createHash('sha256').update(Buffer.from(hexStr, 'hex')).digest('hex');
}

/**
 * @param {string} text
 * @returns {string}
 */
function sha256HexFromUtf8(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * @param {Buffer} key
 * @param {Buffer} data
 * @returns {Buffer}
 */
function hmacSha256(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

const SRP_K = BigInt(`0x${sha256HexFromHex(padHex(SRP_N) + padHex(SRP_G))}`);

/**
 * Generates an ephemeral SRP-6a client keypair (a, A = g^a mod N).
 *
 * @param {() => Buffer} [randomBytesFn]
 * @returns {{ a: bigint, A: bigint }}
 */
function generateSrpKeypair(randomBytesFn = () => crypto.randomBytes(128)) {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const raw = randomBytesFn();
    const a = BigInt(`0x${raw.toString('hex')}`);
    if (a <= 0n) {
      continue;
    }
    const A = modPow(SRP_G, a, SRP_N);
    if (A % SRP_N !== 0n) {
      return { a, A };
    }
  }
  throw new Error('Failed to generate valid SRP ephemeral keypair');
}

/**
 * Formats a UTC Date into Cognito's required TIMESTAMP string:
 * "ddd MMM D HH:mm:ss UTC YYYY" (day is NOT zero-padded; time fields ARE).
 *
 * @param {Date} [now]
 * @returns {string}
 */
function formatCognitoTimestamp(now = new Date()) {
  const weekDay = WEEK_NAMES[now.getUTCDay()];
  const month = MONTH_NAMES[now.getUTCMonth()];
  const day = now.getUTCDate();
  const hours = String(now.getUTCHours()).padStart(2, '0');
  const minutes = String(now.getUTCMinutes()).padStart(2, '0');
  const seconds = String(now.getUTCSeconds()).padStart(2, '0');
  const year = now.getUTCFullYear();
  return `${weekDay} ${month} ${day} ${hours}:${minutes}:${seconds} UTC ${year}`;
}

/**
 * Decodes standard or URL-safe base64 into a Buffer.
 *
 * @param {string} b64
 * @returns {Buffer}
 */
function decodeBase64Flexible(b64) {
  if (typeof b64 !== 'string' || b64.length === 0 || !BASE64_RE.test(b64)) {
    throw new EcoSenseAuthError('Invalid base64 SECRET_BLOCK in Cognito challenge', 'InvalidChallenge', false);
  }
  const normalized = b64.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + '='.repeat(padLen), 'base64');
}

/**
 * Computes the Cognito SRP-6a HKDF key and PASSWORD_CLAIM_SIGNATURE.
 *
 * @param {{
 *   poolName: string,
 *   userIdForSrp: string,
 *   password: string,
 *   a: bigint,
 *   A: bigint,
 *   srpBHex: string,
 *   saltHex: string,
 *   secretBlockBase64: string,
 *   timestamp: string
 * }} params
 * @returns {{ hkdfKey: Buffer, signature: string }}
 */
function computeSrpSignature(params) {
  const {
    poolName,
    userIdForSrp,
    password,
    a,
    A,
    srpBHex,
    saltHex,
    secretBlockBase64,
    timestamp,
  } = params;

  if (!HEX_ONLY_RE.test(srpBHex) || srpBHex.length > 1024) {
    throw new EcoSenseAuthError('Invalid SRP_B parameter from Cognito', 'InvalidChallenge', false);
  }
  if (!HEX_ONLY_RE.test(saltHex) || saltHex.length > 256) {
    throw new EcoSenseAuthError('Invalid SALT parameter from Cognito', 'InvalidChallenge', false);
  }

  const B = BigInt(`0x${srpBHex}`);
  if (B % SRP_N === 0n) {
    throw new EcoSenseAuthError('Illegal SRP_B value (B mod N == 0)', 'InvalidChallenge', false);
  }

  const U = BigInt(`0x${sha256HexFromHex(padHex(A) + padHex(B))}`);
  if (U === 0n) {
    throw new EcoSenseAuthError('Illegal SRP scramble parameter (U == 0)', 'InvalidChallenge', false);
  }

  const salt = BigInt(`0x${saltHex}`);
  const userPassHash = sha256HexFromUtf8(`${poolName}${userIdForSrp}:${password}`);
  const x = BigInt(`0x${sha256HexFromHex(padHex(salt) + userPassHash)}`);

  const gx = modPow(SRP_G, x, SRP_N);
  const S = modPow(B - SRP_K * gx, a + U * x, SRP_N);

  const prk = hmacSha256(Buffer.from(padHex(U), 'hex'), Buffer.from(padHex(S), 'hex'));
  const hkdfKey = hmacSha256(prk, SRP_HKDF_INFO).subarray(0, 16);

  const secretBlockBuf = decodeBase64Flexible(secretBlockBase64);
  const msg = Buffer.concat([
    Buffer.from(poolName, 'utf8'),
    Buffer.from(userIdForSrp, 'utf8'),
    secretBlockBuf,
    Buffer.from(timestamp, 'utf8'),
  ]);
  const signature = hmacSha256(hkdfKey, msg).toString('base64');

  return { hkdfKey, signature };
}

/**
 * Extracts the `exp` timestamp (in ms since epoch) from a JWT payload without
 * logging or mutating the token.
 *
 * @param {string} jwt
 * @returns {number | null}
 */
function parseJwtExpiryMs(jwt) {
  if (typeof jwt !== 'string') {
    return null;
  }
  const parts = jwt.split('.');
  if (parts.length !== 3 || !parts[1]) {
    return null;
  }
  try {
    const normalized = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (normalized.length % 4)) % 4;
    const json = Buffer.from(normalized + '='.repeat(padLen), 'base64').toString('utf8');
    const payload = JSON.parse(json);
    if (payload && typeof payload === 'object' && Number.isFinite(payload.exp) && payload.exp > 0) {
      return Math.round(payload.exp * 1000);
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Normalizes Cognito's `__type` error identifier (strips optional namespace prefix).
 *
 * @param {unknown} rawType
 * @returns {string}
 */
function normalizeCognitoErrorCode(rawType) {
  if (typeof rawType !== 'string' || !rawType) {
    return 'CognitoError';
  }
  const idx = rawType.lastIndexOf('#');
  const code = idx >= 0 ? rawType.slice(idx + 1) : rawType;
  return code.replace(/[^A-Za-z0-9_]/g, '') || 'CognitoError';
}

/**
 * Zero-dependency Amazon Cognito SRP-6a + Refresh Token authenticator.
 * Keeps credentials and tokens in private fields so they cannot be accidentally
 * serialized, inspected, or logged.
 */
class CognitoSrpAuthenticator {
  #email;
  #password;
  #clientId;
  #poolName;
  #endpoint;
  #fetchImpl;
  #nowFn;
  #idToken = null;
  #refreshToken = null;
  #idTokenExpiresAtMs = 0;

  /**
   * @param {{
   *   email: string,
   *   password: string,
   *   clientId?: string,
   *   poolName?: string,
   *   endpoint?: URL,
   *   fetchImpl?: typeof fetch,
   *   nowFn?: () => Date
   * }} options
   */
  constructor(options) {
    this.#email = options.email;
    this.#password = options.password;
    this.#clientId = options.clientId || COGNITO_CLIENT_ID;
    this.#poolName = options.poolName || COGNITO_USER_POOL_NAME;
    this.#endpoint = options.endpoint || COGNITO_ENDPOINT;
    this.#fetchImpl = options.fetchImpl || globalThis.fetch;
    this.#nowFn = options.nowFn || (() => new Date());

    assertPinnedHttpsUrl(this.#endpoint, COGNITO_ENDPOINT);
  }

  /**
   * Clears in-memory tokens (call on shutdown or forced re-auth).
   */
  clearSession() {
    this.#idToken = null;
    this.#refreshToken = null;
    this.#idTokenExpiresAtMs = 0;
  }

  /**
   * Clears only the current ID token while preserving refresh token if available.
   */
  invalidateIdToken() {
    this.#idToken = null;
    this.#idTokenExpiresAtMs = 0;
  }

  /**
   * Returns a valid Cognito ID token, refreshing or logging in via SRP-6a as needed.
   *
   * @returns {Promise<string>}
   */
  async getValidIdToken() {
    const nowMs = this.#nowFn().getTime();
    if (this.#idToken && nowMs + TOKEN_REFRESH_MARGIN_MS < this.#idTokenExpiresAtMs) {
      return this.#idToken;
    }

    if (this.#refreshToken) {
      try {
        await this.#refreshWithToken(this.#refreshToken);
        if (this.#idToken) {
          return this.#idToken;
        }
      } catch {
        // Cognito returns NotAuthorizedException when a refresh token expires
        // or is revoked. Always clear the stale session and fall back to one
        // fresh SRP login with the password; if credentials are actually invalid,
        // loginWithSrp() will surface a fatal EcoSenseAuthError and halt retries.
        this.clearSession();
      }
    }

    await this.loginWithSrp();
    if (!this.#idToken) {
      throw new EcoSenseAuthError('Cognito login did not return an ID token', 'NoSession', false);
    }
    return this.#idToken;
  }

  /**
   * Executes a full AWS Cognito SRP-6a login (never sends plaintext password).
   *
   * @returns {Promise<void>}
   */
  async loginWithSrp() {
    const { a, A } = generateSrpKeypair();

    const initResp = await this.#cognitoRequest('InitiateAuth', {
      AuthFlow: 'USER_SRP_AUTH',
      ClientId: this.#clientId,
      AuthParameters: {
        USERNAME: this.#email,
        SRP_A: A.toString(16),
      },
    });

    if (initResp.AuthenticationResult && typeof initResp.AuthenticationResult.IdToken === 'string') {
      this.#storeAuthResult(initResp.AuthenticationResult);
      return;
    }

    const challengeName = initResp.ChallengeName;
    if (challengeName !== 'PASSWORD_VERIFIER') {
      this.#throwChallengeError(challengeName);
    }

    const params = initResp.ChallengeParameters;
    if (!params || typeof params !== 'object') {
      throw new EcoSenseAuthError('Missing ChallengeParameters in Cognito response', 'InvalidChallenge', false);
    }

    const userIdForSrp = typeof params.USER_ID_FOR_SRP === 'string' && params.USER_ID_FOR_SRP
      ? params.USER_ID_FOR_SRP
      : this.#email;
    const challengeUsername = typeof params.USERNAME === 'string' && params.USERNAME
      ? params.USERNAME
      : userIdForSrp;
    const srpBHex = typeof params.SRP_B === 'string' ? params.SRP_B : '';
    const saltHex = typeof params.SALT === 'string' ? params.SALT : '';
    const secretBlock = typeof params.SECRET_BLOCK === 'string' ? params.SECRET_BLOCK : '';

    const timestamp = formatCognitoTimestamp(this.#nowFn());
    const { signature } = computeSrpSignature({
      poolName: this.#poolName,
      userIdForSrp,
      password: this.#password,
      a,
      A,
      srpBHex,
      saltHex,
      secretBlockBase64: secretBlock,
      timestamp,
    });

    const respondBody = {
      ChallengeName: 'PASSWORD_VERIFIER',
      ClientId: this.#clientId,
      ChallengeResponses: {
        USERNAME: challengeUsername,
        PASSWORD_CLAIM_SECRET_BLOCK: secretBlock,
        TIMESTAMP: timestamp,
        PASSWORD_CLAIM_SIGNATURE: signature,
      },
    };
    if (typeof initResp.Session === 'string' && initResp.Session) {
      respondBody.Session = initResp.Session;
    }

    const verifyResp = await this.#cognitoRequest('RespondToAuthChallenge', respondBody);

    if (verifyResp.ChallengeName && !verifyResp.AuthenticationResult) {
      this.#throwChallengeError(verifyResp.ChallengeName);
    }

    if (!verifyResp.AuthenticationResult || typeof verifyResp.AuthenticationResult.IdToken !== 'string') {
      throw new EcoSenseAuthError('Cognito authentication did not return an ID token', 'NoSession', false);
    }

    this.#storeAuthResult(verifyResp.AuthenticationResult);
  }

  /**
   * @param {string} refreshToken
   * @returns {Promise<void>}
   */
  async #refreshWithToken(refreshToken) {
    const resp = await this.#cognitoRequest('InitiateAuth', {
      AuthFlow: 'REFRESH_TOKEN_AUTH',
      ClientId: this.#clientId,
      AuthParameters: {
        REFRESH_TOKEN: refreshToken,
      },
    });

    if (!resp.AuthenticationResult || typeof resp.AuthenticationResult.IdToken !== 'string') {
      throw new EcoSenseAuthError('Cognito token refresh did not return an ID token', 'RefreshFailed', false);
    }

    this.#storeAuthResult(resp.AuthenticationResult);
  }

  /**
   * @param {Record<string, unknown>} result
   */
  #storeAuthResult(result) {
    const idToken = typeof result.IdToken === 'string' ? result.IdToken : null;
    if (!idToken) {
      throw new EcoSenseAuthError('Missing IdToken in Cognito AuthenticationResult', 'NoSession', false);
    }

    const parsedExpMs = parseJwtExpiryMs(idToken);
    const expiresInSec = Number(result.ExpiresIn);
    const fallbackExpMs = this.#nowFn().getTime() + (
      Number.isFinite(expiresInSec) && expiresInSec > 0 ? expiresInSec * 1000 : 3600 * 1000
    );

    this.#idToken = idToken;
    this.#idTokenExpiresAtMs = parsedExpMs || fallbackExpMs;

    if (typeof result.RefreshToken === 'string' && result.RefreshToken.length > 0) {
      this.#refreshToken = result.RefreshToken;
    }
  }

  /**
   * @param {unknown} challengeName
   */
  #throwChallengeError(challengeName) {
    if (challengeName === 'NEW_PASSWORD_REQUIRED') {
      throw new EcoSenseAuthError(
        'Ecosense account requires a password change — sign in once via the EcoQube app.',
        'NewPasswordRequired',
        true,
      );
    }
    if (challengeName === 'SMS_MFA' || challengeName === 'SOFTWARE_TOKEN_MFA' || challengeName === 'SELECT_MFA_TYPE') {
      throw new EcoSenseAuthError(
        'Ecosense MFA/2FA accounts are not supported by headless polling.',
        'MfaRequired',
        true,
      );
    }
    throw new EcoSenseAuthError(
      `Unsupported Cognito authentication challenge: ${redactForLog(challengeName)}`,
      'UnsupportedChallenge',
      true,
    );
  }

  /**
   * Sends a single Cognito JSON-RPC request to the pinned HTTPS endpoint.
   *
   * @param {'InitiateAuth' | 'RespondToAuthChallenge'} action
   * @param {Record<string, unknown>} payload
   * @returns {Promise<Record<string, any>>}
   */
  async #cognitoRequest(action, payload) {
    assertPinnedHttpsUrl(this.#endpoint, COGNITO_ENDPOINT);

    const response = await this.#fetchImpl(this.#endpoint.toString(), {
      method: 'POST',
      redirect: 'error',
      headers: {
        'Content-Type': 'application/x-amz-json-1.1',
        'X-Amz-Target': `AWSCognitoIdentityProviderService.${action}`,
        Accept: 'application/x-amz-json-1.1, application/json',
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
    });

    const data = await readBoundedJson(
      response,
      MAX_COGNITO_RESPONSE_BYTES,
      ['application/x-amz-json-1.1', 'application/json'],
    );

    if (!response.ok) {
      const errObj = data && typeof data === 'object' ? data : {};
      const code = normalizeCognitoErrorCode(errObj.__type || errObj.code);
      const rawMsg = typeof errObj.message === 'string'
        ? errObj.message
        : (typeof errObj.Message === 'string' ? errObj.Message : `HTTP ${response.status}`);
      const safeMsg = redactForLog(rawMsg, [this.#password, this.#email]);
      throw new EcoSenseAuthError(`Cognito ${code}: ${safeMsg}`, code);
    }

    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      throw new EcoSenseAuthError('Unexpected Cognito response format', 'InvalidResponse', false);
    }

    return data;
  }
}

module.exports = Object.freeze({
  CognitoSrpAuthenticator,
  EcoSenseAuthError,
  SRP_N,
  SRP_K,
  modPow,
  padHex,
  generateSrpKeypair,
  formatCognitoTimestamp,
  computeSrpSignature,
  parseJwtExpiryMs,
});
