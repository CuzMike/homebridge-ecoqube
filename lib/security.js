'use strict';

const {
  DEFAULT_ALARM_BQ,
  DEFAULT_ALARM_PCIL,
  DEFAULT_EXCELLENT_BQ,
  DEFAULT_EXCELLENT_PCIL,
  DEFAULT_GOOD_BQ,
  DEFAULT_GOOD_PCIL,
  DEFAULT_POLLING_MINUTES,
  DEFAULT_WARN_BQ,
  DEFAULT_WARN_PCIL,
  MAX_DEVICES,
  MAX_POLLING_MINUTES,
  MAX_REASONABLE_RADON_BQ,
  MIN_POLLING_MINUTES,
} = require('./constants');

// Regexes used to prevent secrets or PII from ever appearing in logs
const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const BEARER_PATTERN = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b/gi;
const EMAIL_PATTERN = /\b[A-Z0-9._%+-]+(?:@|%40)[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const CONTROL_CHARS_PATTERN = /[\u0000-\u001F\u007F]/g;

/**
 * Redacts JWTs, Bearer tokens, email addresses, explicit secret values, and
 * control characters from any message before logging.
 *
 * @param {unknown} input
 * @param {string[]} [secrets]
 * @returns {string}
 */
function redactForLog(input, secrets = []) {
  let text = typeof input === 'string'
    ? input
    : (input instanceof Error ? input.message : String(input ?? ''));

  for (const secret of secrets) {
    if (typeof secret === 'string' && secret.length >= 3) {
      text = text.split(secret).join('[REDACTED]');
    }
  }

  text = text
    .replace(BEARER_PATTERN, 'Bearer [REDACTED]')
    .replace(JWT_PATTERN, '[REDACTED_JWT]')
    .replace(EMAIL_PATTERN, '[REDACTED_EMAIL]')
    .replace(CONTROL_CHARS_PATTERN, ' ')
    .trim();

  if (text.length > 500) {
    return `${text.slice(0, 500)}...[truncated]`;
  }
  return text;
}

/**
 * Asserts that a target URL strictly uses HTTPS and matches an expected pinned
 * origin (scheme + host + port) and path prefix.
 *
 * @param {URL} targetUrl
 * @param {URL} pinnedBase
 */
function assertPinnedHttpsUrl(targetUrl, pinnedBase) {
  if (!(targetUrl instanceof URL) || !(pinnedBase instanceof URL)) {
    throw new Error('Invalid URL object');
  }
  if (targetUrl.protocol !== 'https:') {
    throw new Error('Only HTTPS endpoints are permitted');
  }
  if (targetUrl.origin !== pinnedBase.origin) {
    throw new Error('Refusing request to non-pinned origin');
  }
  if (!targetUrl.pathname.startsWith(pinnedBase.pathname)) {
    throw new Error('Refusing request outside pinned path');
  }
  if (targetUrl.username || targetUrl.password) {
    throw new Error('Embedded URL credentials are not permitted');
  }
}

/**
 * Reads a Fetch Response body safely with a hard byte limit to prevent memory
 * exhaustion from oversized or malicious upstream responses.
 *
 * @param {Response} response
 * @param {number} maxBytes
 * @returns {Promise<string>}
 */
async function readBoundedText(response, maxBytes) {
  const contentLength = response.headers.get('content-length');
  if (contentLength !== null) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new Error(`Response exceeded maximum allowed size (${maxBytes} bytes)`);
    }
  }

  if (!response.body || typeof response.body.getReader !== 'function') {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new Error(`Response exceeded maximum allowed size (${maxBytes} bytes)`);
    }
    return text;
  }

  const reader = response.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`Response exceeded maximum allowed size (${maxBytes} bytes)`);
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks, totalBytes).toString('utf8');
}

/**
 * Reads and parses a JSON response with strict Content-Type and byte-size checks.
 *
 * @param {Response} response
 * @param {number} maxBytes
 * @param {string[]} allowedContentTypes
 * @returns {Promise<unknown>}
 */
async function readBoundedJson(response, maxBytes, allowedContentTypes) {
  const rawType = (response.headers.get('content-type') || '').toLowerCase();
  const mediaType = rawType.split(';')[0].trim();

  if (!allowedContentTypes.includes(mediaType)) {
    throw new Error(`Unexpected response content-type: ${mediaType || 'missing'}`);
  }

  const text = await readBoundedText(response, maxBytes);
  if (!text) {
    throw new Error('Empty JSON response body');
  }

  try {
    return JSON.parse(text);
  } catch {
    throw new Error('Malformed JSON response body');
  }
}

/**
 * Sanitizes a HomeKit display name so HAP-NodeJS never rejects or warns about
 * leading/trailing whitespace, control characters, or unsupported symbols.
 *
 * @param {unknown} rawName
 * @param {string} fallback
 * @returns {string}
 */
function sanitizeHomeKitName(rawName, fallback) {
  const str = typeof rawName === 'string' ? rawName : '';
  const cleaned = str
    .replace(CONTROL_CHARS_PATTERN, ' ')
    .replace(/[^A-Za-z0-9 '\-.,]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, '')
    .slice(0, 64);

  return cleaned || fallback;
}

/**
 * Sanitizes an identifier such as a serial number or firmware version.
 *
 * @param {unknown} value
 * @param {number} maxLength
 * @returns {string | null}
 */
function sanitizeSafeToken(value, maxLength = 64) {
  if (typeof value !== 'string' && typeof value !== 'number') {
    return null;
  }
  const cleaned = String(value)
    .replace(CONTROL_CHARS_PATTERN, '')
    .trim()
    .replace(/[^A-Za-z0-9._:-]/g, '')
    .slice(0, maxLength);

  return cleaned.length > 0 ? cleaned : null;
}

/**
 * Parses EcoSense timestamp fields into milliseconds since epoch.
 *
 * @param {Record<string, unknown>} rawDevice
 * @returns {number | null}
 */
function parseMeasurementTimestamp(rawDevice) {
  for (const key of ['last_radon_update_time', 'last_update_time']) {
    const val = rawDevice[key];
    if (typeof val === 'string' && val.trim().length > 0 && val.length <= 64) {
      const trimmed = val.trim();
      const iso = /[zZ]|[+-]\d\d:?\d\d$/.test(trimmed) ? trimmed : `${trimmed}Z`;
      const parsed = Date.parse(iso);
      if (Number.isFinite(parsed) && parsed > 0) {
        return parsed;
      }
    }
  }

  const ts = Number(rawDevice.last_update_ts);
  if (Number.isFinite(ts) && ts > 0) {
    return ts < 1e12 ? Math.round(ts * 1000) : Math.round(ts);
  }
  return null;
}

/**
 * Strictly allowlists and validates a single device record returned by the
 * Ecosense cloud API. Personal fields (email, external_ip, wifi_name,
 * geohash, geo_cdnt, device_location, etc.) are never copied or retained.
 *
 * @param {unknown} raw
 * @returns {{
 *   serialNumber: string,
 *   displayName: string,
 *   firmwareVersion: string,
 *   model: string,
 *   radonBq: number | null,
 *   pollingPeriodMinutes: number,
 *   lastMeasurementMs: number | null
 * } | null}
 */
function parseAllowedDeviceRecord(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }

  const serialNumber = sanitizeSafeToken(raw.serial_number, 64);
  if (!serialNumber) {
    return null;
  }

  const fallbackName = sanitizeHomeKitName(`EcoQube ${serialNumber.slice(-4)}`, 'EcoQube');
  const displayName = sanitizeHomeKitName(raw.device_name || raw.name, fallbackName);
  const firmwareVersion = sanitizeSafeToken(raw.fw_version, 32) || 'Unknown';
  const model = sanitizeHomeKitName(raw.model || raw.device_type, 'EcoQube');

  // EcoSense API returns radon_level in Bq/m^3; 0 / null / missing indicates initializing
  let radonBq = null;
  if (raw.radon_level !== null && raw.radon_level !== undefined && raw.radon_level !== '') {
    const num = Number(raw.radon_level);
    if (Number.isFinite(num) && num > 0 && num <= MAX_REASONABLE_RADON_BQ) {
      radonBq = Math.round(num * 10) / 10;
    }
  }

  const rawPeriod = Number(raw.polling_period);
  const pollingPeriodMinutes = Number.isFinite(rawPeriod) && rawPeriod >= 1 && rawPeriod <= 1440
    ? rawPeriod
    : 10;

  const lastMeasurementMs = parseMeasurementTimestamp(raw);

  // Return a null-prototype-safe plain object with only allowlisted keys
  return Object.freeze({
    serialNumber,
    displayName,
    firmwareVersion,
    model,
    radonBq,
    pollingPeriodMinutes,
    lastMeasurementMs,
  });
}

/**
 * Validates and normalizes the raw API payload into an array of allowlisted
 * device records, bounded to MAX_DEVICES.
 *
 * @param {unknown} payload
 * @returns {Array<ReturnType<typeof parseAllowedDeviceRecord>>}
 */
function parseAllowedDeviceList(payload) {
  let rawList = [];
  if (Array.isArray(payload)) {
    rawList = payload;
  } else if (payload && typeof payload === 'object') {
    if (Array.isArray(payload.devices)) {
      rawList = payload.devices;
    } else if ('serial_number' in payload) {
      rawList = [payload];
    }
  }

  const seen = new Set();
  const parsed = [];
  for (const item of rawList) {
    if (parsed.length >= MAX_DEVICES) {
      break;
    }
    const record = parseAllowedDeviceRecord(item);
    if (record && !seen.has(record.serialNumber)) {
      seen.add(record.serialNumber);
      parsed.push(record);
    }
  }
  return parsed;
}

/**
 * Validates and normalizes Homebridge platform config.
 * Supports optional ECOQUBE_PASSWORD environment variable fallback so secrets
 * do not even need to live in config.json if the user prefers systemd env files.
 *
 * @param {Record<string, unknown>} rawConfig
 * @param {Record<string, string | undefined>} [env]
 */
function validateConfig(rawConfig, env = process.env) {
  const cfg = rawConfig && typeof rawConfig === 'object' ? rawConfig : {};
  const warnings = [];

  const email = typeof cfg.email === 'string' ? cfg.email.trim() : '';
  if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error('Invalid or missing "email" in EcoQube plugin configuration');
  }

  const configPassword = typeof cfg.password === 'string' ? cfg.password : '';
  const envPassword = typeof env.ECOQUBE_PASSWORD === 'string' ? env.ECOQUBE_PASSWORD : '';
  const password = configPassword || envPassword;
  if (!password || password.length > 512) {
    throw new Error(
      'Missing "password" in EcoQube plugin configuration (or set ECOQUBE_PASSWORD in the service environment)',
    );
  }

  const unit = cfg.unit === 'bqm3' ? 'bqm3' : 'pcil';
  if (cfg.unit !== undefined && cfg.unit !== 'pcil' && cfg.unit !== 'bqm3') {
    warnings.push('Unsupported unit configured; defaulting to "pcil".');
  }

  let pollingIntervalMinutes = Number.parseInt(String(cfg.pollingIntervalMinutes ?? DEFAULT_POLLING_MINUTES), 10);
  if (!Number.isFinite(pollingIntervalMinutes)) {
    pollingIntervalMinutes = DEFAULT_POLLING_MINUTES;
  }
  if (pollingIntervalMinutes < MIN_POLLING_MINUTES) {
    warnings.push(`pollingIntervalMinutes clamped to minimum (${MIN_POLLING_MINUTES} min).`);
    pollingIntervalMinutes = MIN_POLLING_MINUTES;
  } else if (pollingIntervalMinutes > MAX_POLLING_MINUTES) {
    warnings.push(`pollingIntervalMinutes clamped to maximum (${MAX_POLLING_MINUTES} min).`);
    pollingIntervalMinutes = MAX_POLLING_MINUTES;
  }

  const defaultExcellent = unit === 'bqm3' ? DEFAULT_EXCELLENT_BQ : DEFAULT_EXCELLENT_PCIL;
  const defaultGood = unit === 'bqm3' ? DEFAULT_GOOD_BQ : DEFAULT_GOOD_PCIL;
  const defaultWarn = unit === 'bqm3' ? DEFAULT_WARN_BQ : DEFAULT_WARN_PCIL;
  const defaultAlarm = unit === 'bqm3' ? DEFAULT_ALARM_BQ : DEFAULT_ALARM_PCIL;

  const hasValue = (v) => v !== undefined && v !== null && v !== '';

  let warnThreshold = hasValue(cfg.warnThreshold) ? Number(cfg.warnThreshold) : defaultWarn;
  let alarmThreshold = hasValue(cfg.alarmThreshold) ? Number(cfg.alarmThreshold) : defaultAlarm;

  if (!Number.isFinite(warnThreshold) || warnThreshold <= 0 || warnThreshold > 10000) {
    warnings.push(`Invalid warnThreshold; using default (${defaultWarn}).`);
    warnThreshold = defaultWarn;
  }
  if (!Number.isFinite(alarmThreshold) || alarmThreshold <= 0 || alarmThreshold > 10000) {
    warnings.push(`Invalid alarmThreshold; using default (${defaultAlarm}).`);
    alarmThreshold = defaultAlarm;
  }
  if (alarmThreshold <= warnThreshold) {
    warnings.push(`alarmThreshold must exceed warnThreshold; using defaults (${defaultWarn} / ${defaultAlarm}).`);
    warnThreshold = defaultWarn;
    alarmThreshold = defaultAlarm;
  }

  // Default lower cutoffs cleanly (or scale down if user only customized a low warnThreshold)
  const fallbackGood = defaultGood < warnThreshold ? defaultGood : Math.round(warnThreshold * 0.74 * 100) / 100;
  const fallbackExcellent = defaultExcellent < fallbackGood ? defaultExcellent : Math.round(warnThreshold * 0.37 * 100) / 100;

  let excellentThreshold = hasValue(cfg.excellentThreshold) ? Number(cfg.excellentThreshold) : fallbackExcellent;
  let goodThreshold = hasValue(cfg.goodThreshold) ? Number(cfg.goodThreshold) : fallbackGood;

  if (!Number.isFinite(excellentThreshold) || excellentThreshold <= 0 || excellentThreshold > 10000) {
    warnings.push(`Invalid excellentThreshold; using default (${fallbackExcellent}).`);
    excellentThreshold = fallbackExcellent;
  }
  if (!Number.isFinite(goodThreshold) || goodThreshold <= 0 || goodThreshold > 10000) {
    warnings.push(`Invalid goodThreshold; using default (${fallbackGood}).`);
    goodThreshold = fallbackGood;
  }
  if (!(excellentThreshold < goodThreshold && goodThreshold < warnThreshold)) {
    warnings.push(
      `Thresholds must satisfy excellentThreshold < goodThreshold < warnThreshold < alarmThreshold; using defaults (${fallbackExcellent} / ${fallbackGood} / ${warnThreshold} / ${alarmThreshold}).`,
    );
    excellentThreshold = fallbackExcellent;
    goodThreshold = fallbackGood;
  }

  const allowedScales = [1, 10, 100];
  let pm25Scale = cfg.pm25Scale !== undefined ? Number(cfg.pm25Scale) : 1;
  if (!allowedScales.includes(pm25Scale)) {
    warnings.push('Unsupported pm25Scale configured; defaulting to 1.');
    pm25Scale = 1;
  }

  return {
    config: Object.freeze({
      name: sanitizeHomeKitName(cfg.name, 'EcoQube'),
      email,
      password,
      unit,
      pollingIntervalMinutes,
      excellentThreshold,
      goodThreshold,
      warnThreshold,
      alarmThreshold,
      exposeNumericAsPm25: cfg.exposeNumericAsPm25 !== false,
      pm25Scale,
      exposeHighRadonAlertSensor: cfg.exposeHighRadonAlertSensor === true,
      debugLogging: cfg.debugLogging === true,
    }),
    warnings,
  };
}

module.exports = Object.freeze({
  redactForLog,
  assertPinnedHttpsUrl,
  readBoundedText,
  readBoundedJson,
  sanitizeHomeKitName,
  sanitizeSafeToken,
  parseMeasurementTimestamp,
  parseAllowedDeviceRecord,
  parseAllowedDeviceList,
  validateConfig,
});
