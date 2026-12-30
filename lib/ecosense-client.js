'use strict';

const {
  ECOSENSE_DEVICES_ENDPOINT,
  HTTP_TIMEOUT_MS,
  MAX_API_RESPONSE_BYTES,
} = require('./constants');
const { CognitoSrpAuthenticator, EcoSenseAuthError } = require('./cognito-srp');
const {
  assertPinnedHttpsUrl,
  parseAllowedDeviceList,
  readBoundedJson,
} = require('./security');

class EcoSenseApiError extends Error {
  /**
   * @param {string} message
   * @param {number} status
   */
  constructor(message, status) {
    super(message);
    this.name = 'EcoSenseApiError';
    this.status = status;
  }
}

/**
 * Hardened Ecosense cloud API client.
 * - Uses Cognito SRP-6a (plaintext password is never sent over the network).
 * - Enforces HTTPS-only pinned hostnames and `redirect: 'error'` so bearer tokens
 *   can never be leaked via server redirects.
 * - Enforces strict response byte limits and Content-Type verification.
 * - Deduplicates concurrent polling calls (single-flight lock).
 * - Strips all personal/PII fields via an allowlist parser before returning devices.
 */
class EcoSenseClient {
  #email;
  #auth;
  #devicesEndpoint;
  #fetchImpl;
  #inFlightFetch = null;

  /**
   * @param {{
   *   email: string,
   *   password: string,
   *   authenticator?: CognitoSrpAuthenticator,
   *   devicesEndpoint?: URL,
   *   fetchImpl?: typeof fetch,
   *   nowFn?: () => Date
   * }} options
   */
  constructor(options) {
    this.#email = options.email;
    this.#devicesEndpoint = options.devicesEndpoint || ECOSENSE_DEVICES_ENDPOINT;
    this.#fetchImpl = options.fetchImpl || globalThis.fetch;

    assertPinnedHttpsUrl(this.#devicesEndpoint, ECOSENSE_DEVICES_ENDPOINT);

    this.#auth = options.authenticator || new CognitoSrpAuthenticator({
      email: options.email,
      password: options.password,
      fetchImpl: this.#fetchImpl,
      nowFn: options.nowFn,
    });
  }

  /**
   * Clears all cached tokens from memory.
   */
  clearSession() {
    this.#auth.clearSession();
  }

  /**
   * Fetches and sanitizes all EcoQube devices for the account.
   * Retries once with a fresh SRP login if the API responds 401 or 403.
   *
   * @returns {Promise<ReturnType<typeof parseAllowedDeviceList>>}
   */
  async getDevices() {
    if (this.#inFlightFetch) {
      return this.#inFlightFetch;
    }

    const promise = this.#fetchDevicesWithSingleReauth();
    this.#inFlightFetch = promise;

    try {
      return await promise;
    } finally {
      if (this.#inFlightFetch === promise) {
        this.#inFlightFetch = null;
      }
    }
  }

  async #fetchDevicesWithSingleReauth() {
    const token = await this.#auth.getValidIdToken();
    try {
      return await this.#requestDevices(token);
    } catch (err) {
      if (err instanceof EcoSenseApiError && (err.status === 401 || err.status === 403)) {
        this.#auth.clearSession();
        const freshToken = await this.#auth.getValidIdToken();
        return this.#requestDevices(freshToken);
      }
      throw err;
    }
  }

  /**
   * @param {string} idToken
   */
  async #requestDevices(idToken) {
    const url = new URL(this.#devicesEndpoint.toString());
    url.searchParams.set('email', this.#email);
    assertPinnedHttpsUrl(url, ECOSENSE_DEVICES_ENDPOINT);

    const response = await this.#fetchImpl(url.toString(), {
      method: 'GET',
      redirect: 'error',
      headers: {
        Authorization: `Bearer ${idToken}`,
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
    });

    if (!response.ok) {
      // Drain/cancel body without logging untrusted upstream payload
      if (response.body && typeof response.body.cancel === 'function') {
        await response.body.cancel().catch(() => {});
      }
      throw new EcoSenseApiError(`Ecosense API returned HTTP ${response.status}`, response.status);
    }

    const payload = await readBoundedJson(
      response,
      MAX_API_RESPONSE_BYTES,
      ['application/json'],
    );

    return parseAllowedDeviceList(payload);
  }
}

module.exports = Object.freeze({
  EcoSenseClient,
  EcoSenseApiError,
  EcoSenseAuthError,
});
