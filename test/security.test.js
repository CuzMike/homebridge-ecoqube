'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  assertPinnedHttpsUrl,
  parseAllowedDeviceList,
  parseAllowedDeviceRecord,
  readBoundedJson,
  redactForLog,
  sanitizeHomeKitName,
  validateConfig,
} = require('../lib/security');
const {
  AIR_QUALITY,
  isDeviceFresh,
  mapRadonToAirQuality,
  toDisplayUnit,
  toPm25ProxyValue,
} = require('../lib/radon');

test('redactForLog strips passwords, emails (raw and URL-encoded), JWTs, Bearer tokens, and control chars', () => {
  const jwt = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789';
  const msg = `Auth failed for alice@example.com (url?email=alice%40example.com) using Bearer secretTokenValue99 and ${jwt} pw=MyPass!\r\nInjected`;
  const redacted = redactForLog(msg, ['MyPass!']);

  assert.ok(!redacted.includes('alice@example.com'));
  assert.ok(!redacted.includes('alice%40example.com'));
  assert.ok(!redacted.includes('secretTokenValue99'));
  assert.ok(!redacted.includes('eyJhbGci'));
  assert.ok(!redacted.includes('MyPass!'));
  assert.ok(!/[\r\n]/.test(redacted));
});

test('assertPinnedHttpsUrl blocks HTTP, alternate origins, path traversal, and embedded creds', () => {
  const pinned = new URL('https://api.cloud.ecosense.io/api/v1/device');

  assert.doesNotThrow(() => assertPinnedHttpsUrl(new URL('https://api.cloud.ecosense.io/api/v1/device?email=a%40b.com'), pinned));
  assert.throws(() => assertPinnedHttpsUrl(new URL('http://api.cloud.ecosense.io/api/v1/device'), pinned));
  assert.throws(() => assertPinnedHttpsUrl(new URL('https://evil.example.com/api/v1/device'), pinned));
  assert.throws(() => assertPinnedHttpsUrl(new URL('https://api.cloud.ecosense.io/other'), pinned));
  assert.throws(() => assertPinnedHttpsUrl(new URL('https://user:pass@api.cloud.ecosense.io/api/v1/device'), pinned));
});

test('readBoundedJson rejects oversized bodies and unexpected content types', async () => {
  const big = JSON.stringify({ data: 'x'.repeat(2048) });
  const oversizedResp = new Response(big, {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
  await assert.rejects(() => readBoundedJson(oversizedResp, 512, ['application/json']), /maximum allowed size/);

  const htmlResp = new Response('<html>error</html>', {
    status: 200,
    headers: { 'content-type': 'text/html' },
  });
  await assert.rejects(() => readBoundedJson(htmlResp, 1024, ['application/json']), /Unexpected response content-type/);
});

test('parseAllowedDeviceRecord strips all PII and blocks prototype pollution', () => {
  const maliciousPayload = JSON.parse(`{
    "serial_number": "EQ202501234",
    "device_name": "  Basement EcoQube!\\n\\t  ",
    "fw_version": "1.2.3",
    "radon_level": 111,
    "polling_period": 10,
    "last_radon_update_time": "2026-12-30T17:00:00",
    "email": "private@example.com",
    "external_ip": "1.2.3.4",
    "wifi_name": "MyHomeWiFi",
    "geohash": "dr5regw",
    "geo_cdnt": "40.7,-74.0",
    "device_location": "123 Main St",
    "__proto__": { "polluted": true }
  }`);

  const parsed = parseAllowedDeviceRecord(maliciousPayload);
  assert.ok(parsed);
  assert.equal(({}).polluted, undefined);
  assert.equal(parsed.serialNumber, 'EQ202501234');
  assert.equal(parsed.displayName, 'Basement EcoQube');
  assert.equal(parsed.firmwareVersion, '1.2.3');
  assert.equal(parsed.radonBq, 111);
  assert.equal(parsed.lastMeasurementMs, Date.parse('2026-12-30T17:00:00Z'));

  // Ensure ZERO PII fields remain
  const keys = Object.keys(parsed);
  for (const forbidden of ['email', 'external_ip', 'wifi_name', 'geohash', 'geo_cdnt', 'device_location']) {
    assert.ok(!keys.includes(forbidden));
  }
});

test('parseAllowedDeviceList deduplicates serials and ignores invalid records', () => {
  const list = parseAllowedDeviceList([
    { serial_number: 'EQ001', radon_level: 74 },
    { serial_number: 'EQ001', radon_level: 999 }, // duplicate
    { serial_number: '', radon_level: 50 },       // missing serial
    null,
    { serial_number: 'EQ002', radon_level: 0 },   // initializing -> null radonBq
  ]);
  assert.equal(list.length, 2);
  assert.equal(list[0].radonBq, 74);
  assert.equal(list[1].radonBq, null);
});

test('sanitizeHomeKitName removes unsupported characters and trailing spaces', () => {
  assert.equal(sanitizeHomeKitName('  Front Radon!  ', 'EcoQube'), 'Front Radon');
  assert.equal(sanitizeHomeKitName('!!!', 'EcoQube'), 'EcoQube');
});

test('validateConfig enforces bounds, defaults, all 4 thresholds, pm25Scale allowlist, and ECOQUBE_PASSWORD env fallback', () => {
  const { config, warnings } = validateConfig(
    { email: ' user@example.com ', pollingIntervalMinutes: 1, warnThreshold: 5, alarmThreshold: 3, pm25Scale: 99 },
    { ECOQUBE_PASSWORD: 'env-secret-password' },
  );
  assert.equal(config.email, 'user@example.com');
  assert.equal(config.password, 'env-secret-password');
  assert.equal(config.pollingIntervalMinutes, 5);
  assert.equal(config.excellentThreshold, 1.0);
  assert.equal(config.goodThreshold, 2.0);
  assert.equal(config.warnThreshold, 2.7);
  assert.equal(config.alarmThreshold, 4.0);
  assert.equal(config.pm25Scale, 1);
  assert.equal(warnings.length, 3);

  const custom = validateConfig({
    email: 'user@example.com',
    password: 'abc',
    excellentThreshold: 0.8,
    goodThreshold: 1.5,
    warnThreshold: 2.5,
    alarmThreshold: 4.0,
    pm25Scale: 10,
  }, {});
  assert.equal(custom.config.excellentThreshold, 0.8);
  assert.equal(custom.config.goodThreshold, 1.5);
  assert.equal(custom.config.warnThreshold, 2.5);
  assert.equal(custom.config.alarmThreshold, 4.0);
  assert.equal(custom.config.pm25Scale, 10);
  assert.equal(custom.warnings.length, 0);

  // Out-of-order lower thresholds fall back safely
  const badOrder = validateConfig({
    email: 'user@example.com',
    password: 'abc',
    excellentThreshold: 2.5,
    goodThreshold: 2.0,
    warnThreshold: 2.7,
    alarmThreshold: 4.0,
  }, {});
  assert.equal(badOrder.config.excellentThreshold, 1.0);
  assert.equal(badOrder.config.goodThreshold, 2.0);
  assert.equal(badOrder.warnings.length, 1);

  assert.throws(() => validateConfig({ email: 'bad-email', password: 'abc' }, {}));
  assert.throws(() => validateConfig({ email: 'user@example.com' }, {}));

  // Selecting Bq/m^3 without explicit thresholds uses Bq/m^3 defaults (even if UI sends empty/null)
  const bqDefaults = validateConfig({
    email: 'user@example.com',
    password: 'abc',
    unit: 'bqm3',
    excellentThreshold: '',
    goodThreshold: null,
  }, {});
  assert.equal(bqDefaults.config.excellentThreshold, 37);
  assert.equal(bqDefaults.config.goodThreshold, 74);
  assert.equal(bqDefaults.config.warnThreshold, 100);
  assert.equal(bqDefaults.config.alarmThreshold, 150);
  assert.equal(bqDefaults.warnings.length, 0);
});

test('radon conversion, EPA AirQuality mapping, PM2.5 proxy scaling, and freshness checks', () => {
  assert.equal(toDisplayUnit(148, 'pcil'), 4.0);
  assert.equal(toDisplayUnit(148, 'bqm3'), 148);
  assert.equal(toDisplayUnit(0, 'pcil'), null);

  const thresholds = { excellentThreshold: 1.0, goodThreshold: 2.0, warnThreshold: 2.7, alarmThreshold: 4.0 };
  assert.equal(mapRadonToAirQuality(null, thresholds), AIR_QUALITY.UNKNOWN);
  assert.equal(mapRadonToAirQuality(0.99, thresholds), AIR_QUALITY.EXCELLENT);
  assert.equal(mapRadonToAirQuality(1.0, thresholds), AIR_QUALITY.GOOD);
  assert.equal(mapRadonToAirQuality(1.99, thresholds), AIR_QUALITY.GOOD);
  assert.equal(mapRadonToAirQuality(2.0, thresholds), AIR_QUALITY.FAIR);
  assert.equal(mapRadonToAirQuality(2.69, thresholds), AIR_QUALITY.FAIR);
  assert.equal(mapRadonToAirQuality(2.7, thresholds), AIR_QUALITY.INFERIOR);
  assert.equal(mapRadonToAirQuality(3.99, thresholds), AIR_QUALITY.INFERIOR);
  assert.equal(mapRadonToAirQuality(4.0, thresholds), AIR_QUALITY.POOR);

  assert.equal(toPm25ProxyValue(2.46, 1), 2.5);
  assert.equal(toPm25ProxyValue(1.5, 10), 15);
  assert.equal(toPm25ProxyValue(1.54, 100), 154);
  assert.equal(toPm25ProxyValue(15, 100), 1000); // clamped to HAP max 1000
  assert.equal(toPm25ProxyValue(1500, 1), 1000);
  assert.equal(toPm25ProxyValue(null, 10), 0);

  const now = Date.parse('2026-12-30T17:30:00Z');
  assert.equal(isDeviceFresh(now - 10 * 60 * 1000, 10, now), true);
  assert.equal(isDeviceFresh(now - 45 * 60 * 1000, 10, now), false);
});
