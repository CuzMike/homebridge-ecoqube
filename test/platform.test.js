'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('node:events');

const registerPlugin = require('../index');
const { EcoQubePlatform } = require('../lib/platform');
const { EcoSenseAuthError } = require('../lib/cognito-srp');
const { AIR_QUALITY } = require('../lib/radon');

function createMockHomebridgeApi() {
  const emitter = new EventEmitter();

  const Service = {
    AccessoryInformation: 'AccessoryInformation',
    AirQualitySensor: 'AirQualitySensor',
    ContactSensor: 'ContactSensor',
  };

  const Characteristic = {
    Manufacturer: 'Manufacturer',
    Model: 'Model',
    SerialNumber: 'SerialNumber',
    FirmwareRevision: 'FirmwareRevision',
    Name: 'Name',
    AirQuality: 'AirQuality',
    PM2_5Density: 'PM2_5Density',
    StatusActive: 'StatusActive',
    StatusFault: Object.assign('StatusFault', { NO_FAULT: 0, GENERAL_FAULT: 1 }),
    ContactSensorState: Object.assign('ContactSensorState', {
      CONTACT_DETECTED: 0,
      CONTACT_NOT_DETECTED: 1,
    }),
  };

  class MockHapStatusError extends Error {
    constructor(hapStatus) {
      super(`HAP status ${hapStatus}`);
      this.hapStatus = hapStatus;
    }
  }

  const HAPStatus = {
    SERVICE_COMMUNICATION_FAILURE: -70402,
  };

  class MockCharacteristic {
    constructor(name) {
      this.name = name;
      this.onGetHandler = null;
    }

    onGet(fn) {
      this.onGetHandler = fn;
      return this;
    }
  }

  class MockService {
    constructor(type, displayName, subtype) {
      this.type = type;
      this.displayName = displayName;
      this.subtype = subtype;
      this.values = new Map();
      this.characteristics = new Map();
    }

    setCharacteristic(char, value) {
      this.values.set(String(char), value);
      return this;
    }

    updateCharacteristic(char, value) {
      this.values.set(String(char), value);
      return this;
    }

    testCharacteristic(char) {
      return this.values.has(String(char));
    }

    getCharacteristic(char) {
      const key = String(char);
      if (!this.characteristics.has(key)) {
        this.characteristics.set(key, new MockCharacteristic(key));
      }
      return this.characteristics.get(key);
    }

    removeCharacteristic(char) {
      const key = char instanceof MockCharacteristic ? char.name : String(char);
      this.values.delete(key);
      this.characteristics.delete(key);
    }
  }

  class MockPlatformAccessory {
    constructor(displayName, uuid) {
      this.displayName = displayName;
      this.UUID = uuid;
      this.context = {};
      this.services = [];
    }

    getService(type) {
      return this.services.find((s) => s.type === type && !s.subtype) || null;
    }

    getServiceById(type, subtype) {
      return this.services.find((s) => s.type === type && s.subtype === subtype) || null;
    }

    addService(type, displayName, subtype) {
      const svc = new MockService(type, displayName, subtype);
      this.services.push(svc);
      return svc;
    }

    removeService(svc) {
      this.services = this.services.filter((s) => s !== svc);
    }
  }

  const registered = [];
  const updated = [];
  const platforms = [];

  const api = {
    hap: {
      Service,
      Characteristic,
      HapStatusError: MockHapStatusError,
      HAPStatus,
      uuid: {
        generate: (input) => `uuid:${input}`,
      },
    },
    platformAccessory: MockPlatformAccessory,
    on: (ev, fn) => emitter.on(ev, fn),
    emit: (ev) => emitter.emit(ev),
    registerPlatform: (name, ctor) => platforms.push({ name, ctor }),
    registerPlatformAccessories: (_plugin, _platform, accs) => registered.push(...accs),
    updatePlatformAccessories: (accs) => updated.push(...accs),
    _registered: registered,
    _updated: updated,
    _platforms: platforms,
  };

  return api;
}

function createMockLogger() {
  const entries = [];
  return {
    entries,
    info: (m) => entries.push({ level: 'info', msg: m }),
    warn: (m) => entries.push({ level: 'warn', msg: m }),
    error: (m) => entries.push({ level: 'error', msg: m }),
    debug: (m) => entries.push({ level: 'debug', msg: m }),
  };
}

test('index.js registers EcoQube platform cleanly', () => {
  const api = createMockHomebridgeApi();
  registerPlugin(api);
  assert.equal(api._platforms.length, 1);
  assert.equal(api._platforms[0].name, 'EcoQube');
  assert.equal(api._platforms[0].ctor, EcoQubePlatform);
});

test('EcoQubePlatform discovers device, sets characteristics, keeps secrets off config/logs/context', async () => {
  const api = createMockHomebridgeApi();
  const log = createMockLogger();
  const nowMs = Date.parse('2026-12-30T17:30:00Z');
  let cleared = false;

  const mockClient = {
    async getDevices() {
      return [
        {
          serialNumber: 'EQ998877',
          displayName: 'Basement EcoQube',
          firmwareVersion: '1.4.2',
          model: 'EcoQube',
          radonBq: 155.4, // 4.2 pCi/L -> POOR (>= 4.0)
          pollingPeriodMinutes: 10,
          lastMeasurementMs: nowMs - 5 * 60 * 1000,
        },
      ];
    },
    clearSession() {
      cleared = true;
    },
  };

  const platform = new EcoQubePlatform(
    log,
    {
      name: 'EcoQube',
      email: 'owner@example.com',
      password: 'TopSecretPassword42!',
      unit: 'pcil',
      pollingIntervalMinutes: 10,
      warnThreshold: 2.7,
      alarmThreshold: 4.0,
      exposeNumericAsPm25: true,
      exposeHighRadonAlertSensor: true,
      debugLogging: true,
    },
    api,
    { client: mockClient },
  );

  // Credentials must NOT be exposed on public platform.config
  assert.equal('password' in platform.config, false);
  assert.equal('email' in platform.config, false);

  await platform.pollNow(nowMs);

  assert.equal(api._registered.length, 1);
  const acc = api._registered[0];
  const aq = acc.getService('AirQualitySensor');
  const alert = acc.getServiceById('ContactSensor', 'high-radon-alert');

  assert.equal(aq.values.get('AirQuality'), AIR_QUALITY.POOR);
  assert.equal(aq.values.get('PM2_5Density'), 4.2);
  assert.equal(aq.values.get('StatusActive'), true);
  assert.equal(aq.values.get('StatusFault'), 0);

  // High radon contact sensor opens (CONTACT_NOT_DETECTED == 1) when >= 4.0 pCi/L
  assert.equal(alert.values.get('ContactSensorState'), 1);

  // Cached context must not contain credentials or PII
  const ctxStr = JSON.stringify(acc.context);
  assert.ok(!ctxStr.includes('owner@example.com'));
  assert.ok(!ctxStr.includes('TopSecretPassword42!'));

  // Logs must not contain credentials or email
  const allLogs = log.entries.map((e) => e.msg).join('\n');
  assert.ok(!allLogs.includes('owner@example.com'));
  assert.ok(!allLogs.includes('TopSecretPassword42!'));

  // Shutdown clears in-memory session
  api.emit('shutdown');
  assert.equal(cleared, true);
});

test('EcoQubePlatform halts retries immediately on fatal Cognito auth error', async () => {
  const api = createMockHomebridgeApi();
  const log = createMockLogger();

  const mockClient = {
    async getDevices() {
      throw new EcoSenseAuthError('Bad credentials for owner@example.com', 'NotAuthorizedException', true);
    },
    clearSession() {},
  };

  const platform = new EcoQubePlatform(
    log,
    { email: 'owner@example.com', password: 'WrongPassword!' },
    api,
    { client: mockClient },
  );

  await platform.pollNow();

  const errorLogs = log.entries.filter((e) => e.level === 'error').map((e) => e.msg).join('\n');
  assert.match(errorLogs, /Fatal authentication error \(NotAuthorizedException\)/);
  assert.ok(!errorLogs.includes('owner@example.com'));
  assert.ok(!errorLogs.includes('WrongPassword!'));

  platform.shutdown();
});

test('EcoQubePlatform applies pm25Scale without altering AirQuality thresholds', async () => {
  const api = createMockHomebridgeApi();
  const log = createMockLogger();
  const nowMs = Date.parse('2026-12-30T17:30:00Z');

  const mockClient = {
    async getDevices() {
      return [
        {
          serialNumber: 'EQ112233',
          displayName: 'Basement EcoQube',
          firmwareVersion: '1.4.2',
          model: 'EcoQube',
          radonBq: 55.5, // 1.5 pCi/L -> GOOD (2)
          pollingPeriodMinutes: 10,
          lastMeasurementMs: nowMs - 2 * 60 * 1000,
        },
      ];
    },
    clearSession() {},
  };

  const platform = new EcoQubePlatform(
    log,
    {
      email: 'owner@example.com',
      password: 'TopSecretPassword42!',
      unit: 'pcil',
      pm25Scale: 10,
    },
    api,
    { client: mockClient },
  );

  await platform.pollNow(nowMs);

  const acc = api._registered[0];
  const aq = acc.getService('AirQualitySensor');
  assert.equal(aq.values.get('AirQuality'), AIR_QUALITY.GOOD);
  assert.equal(aq.values.get('PM2_5Density'), 15);

  platform.shutdown();
});

test('High Radon alert sensor shows No Response before first reading and preserves open state when device returns 0/null', async () => {
  const api = createMockHomebridgeApi();
  const log = createMockLogger();
  const nowMs = Date.parse('2026-12-30T17:30:00Z');

  let currentRadonBq = null; // First poll: device initializing (0 / null)
  const mockClient = {
    async getDevices() {
      return [
        {
          serialNumber: 'EQ777777',
          displayName: 'Basement EcoQube',
          firmwareVersion: '1.4.2',
          model: 'EcoQube',
          radonBq: currentRadonBq,
          pollingPeriodMinutes: 10,
          lastMeasurementMs: nowMs - 2 * 60 * 1000,
        },
      ];
    },
    clearSession() {},
  };

  const platform = new EcoQubePlatform(
    log,
    {
      email: 'owner@example.com',
      password: 'TopSecretPassword42!',
      unit: 'pcil',
      exposeHighRadonAlertSensor: true,
    },
    api,
    { client: mockClient },
  );

  // 1) Initial poll with no reading -> ContactSensorState must be HapStatusError (No Response), NOT 0 (closed)
  await platform.pollNow(nowMs);
  const acc = api._registered[0];
  const alert = acc.getServiceById('ContactSensor', 'high-radon-alert');
  const initialVal = alert.values.get('ContactSensorState');
  assert.ok(initialVal instanceof api.hap.HapStatusError);
  assert.equal(initialVal.hapStatus, api.hap.HAPStatus.SERVICE_COMMUNICATION_FAILURE);

  const contactChar = alert.getCharacteristic('ContactSensorState');
  assert.throws(
    () => contactChar.onGetHandler(),
    (err) => err instanceof api.hap.HapStatusError && err.hapStatus === api.hap.HAPStatus.SERVICE_COMMUNICATION_FAILURE,
  );

  // 2) High radon reading arrives (185 Bq/m^3 = 5.0 pCi/L >= 4.0) -> alert opens (1)
  currentRadonBq = 185;
  await platform.pollNow(nowMs + 60_000);
  assert.equal(alert.values.get('ContactSensorState'), 1);
  assert.equal(contactChar.onGetHandler(), 1);
  assert.equal(alert.values.get('StatusFault'), 0);

  // 3) Monitor restarts and sends 0 / null -> alert MUST remain open (1) instead of resetting to closed (0)
  currentRadonBq = null;
  await platform.pollNow(nowMs + 120_000);
  assert.equal(alert.values.get('ContactSensorState'), 1);
  assert.equal(contactChar.onGetHandler(), 1);
  assert.equal(alert.values.get('StatusFault'), 1);

  // 4) Monitor finishes initializing and reports safe radon (37 Bq/m^3 = 1.0 pCi/L < 4.0) -> alert closes (0)
  currentRadonBq = 37;
  await platform.pollNow(nowMs + 180_000);
  assert.equal(alert.values.get('ContactSensorState'), 0);
  assert.equal(contactChar.onGetHandler(), 0);
  assert.equal(alert.values.get('StatusFault'), 0);

  platform.shutdown();
});
