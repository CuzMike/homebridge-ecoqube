'use strict';

const {
  MAX_BACKOFF_MS,
  PLATFORM_NAME,
  PLUGIN_NAME,
} = require('./constants');
const { EcoSenseClient, EcoSenseAuthError } = require('./ecosense-client');
const { EcoQubeAccessory } = require('./accessory');
const { redactForLog, validateConfig } = require('./security');

/**
 * Homebridge DynamicPlatformPlugin for Ecosense EcoQube radon monitors.
 */
class EcoQubePlatform {
  #client = null;
  #secrets = [];
  #pollTimer = null;
  #stopped = false;
  #consecutiveFailures = 0;

  /**
   * @param {any} log Homebridge Logger
   * @param {Record<string, unknown>} rawConfig
   * @param {any} api Homebridge API
   * @param {{ client?: EcoSenseClient, env?: Record<string, string | undefined> }} [deps]
   */
  constructor(log, rawConfig, api, deps = {}) {
    this.rawLog = log;
    this.api = api;
    this.accessories = new Map();
    this.handlers = new Map();
    this.config = null;

    let validated;
    try {
      validated = validateConfig(rawConfig, deps.env);
    } catch (err) {
      this.#logError(`Configuration error: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }

    const { email, password, ...publicConfig } = validated.config;
    this.config = Object.freeze(publicConfig);
    this.#secrets = [password, email, encodeURIComponent(email)];

    for (const warning of validated.warnings) {
      this.#logWarn(warning);
    }

    this.#client = deps.client || new EcoSenseClient({
      email,
      password,
    });

    this.api.on('didFinishLaunching', () => {
      if (this.#stopped) {
        return;
      }
      this.#logInfo(
        `EcoQube platform ready (unit: ${this.config.unit}, poll: ${this.config.pollingIntervalMinutes}m, thresholds: ${this.config.excellentThreshold}/${this.config.goodThreshold}/${this.config.warnThreshold}/${this.config.alarmThreshold}).`,
      );
      void this.pollNow();
    });

    this.api.on('shutdown', () => {
      this.shutdown();
    });
  }

  /**
   * Called by Homebridge when restoring cached accessories from disk.
   *
   * @param {any} accessory
   */
  configureAccessory(accessory) {
    if (!accessory || typeof accessory.UUID !== 'string') {
      return;
    }
    this.accessories.set(accessory.UUID, accessory);
    if (this.config) {
      this.handlers.set(accessory.UUID, new EcoQubeAccessory(this, accessory));
    }
  }

  /**
   * Performs one polling cycle, updates HomeKit accessories, and schedules the next poll.
   *
   * @param {number} [nowMs]
   */
  async pollNow(nowMs = Date.now()) {
    if (this.#stopped || !this.#client || !this.config) {
      return;
    }

    this.#clearTimer();

    try {
      const devices = await this.#client.getDevices();
      this.#consecutiveFailures = 0;

      const seenUuids = new Set();
      for (const device of devices) {
        const uuid = this.api.hap.uuid.generate(`${PLUGIN_NAME}:${device.serialNumber}`);
        seenUuids.add(uuid);

        let accessory = this.accessories.get(uuid);
        let handler = this.handlers.get(uuid);

        if (!accessory) {
          this.#logInfo(`Discovered EcoQube monitor: ${device.displayName} (serial ending ${device.serialNumber.slice(-4)})`);
          accessory = new this.api.platformAccessory(device.displayName, uuid);
          accessory.context.device = {
            serialNumber: device.serialNumber,
            displayName: device.displayName,
            firmwareVersion: device.firmwareVersion,
            model: device.model,
          };
          handler = new EcoQubeAccessory(this, accessory);
          this.accessories.set(uuid, accessory);
          this.handlers.set(uuid, handler);
          this.api.registerPlatformAccessories(PLUGIN_NAME, PLATFORM_NAME, [accessory]);
        } else if (!handler) {
          handler = new EcoQubeAccessory(this, accessory);
          this.handlers.set(uuid, handler);
        }

        const state = handler.updateFromDevice(device, nowMs);
        this.#logDebug(
          `${device.displayName}: radon=${state.displayValue ?? 'init'} ${this.config.unit}, airQuality=${state.airQuality}, fresh=${state.fresh}`,
        );
      }

      // Mark any cached accessories not returned in this poll as unavailable (do not delete on transient omissions)
      for (const [uuid, handler] of this.handlers.entries()) {
        if (!seenUuids.has(uuid)) {
          handler.markUnavailable();
        }
      }

      if (devices.length === 0) {
        this.#logWarn('Ecosense cloud returned 0 EcoQube devices for this account.');
      }

      this.#scheduleNext(this.config.pollingIntervalMinutes * 60 * 1000);
    } catch (err) {
      if (err instanceof EcoSenseAuthError && err.fatal) {
        this.#logError(
          `Fatal authentication error (${err.code}): ${err.message}. Stopping automatic retries to protect your Ecosense account — fix credentials and restart Homebridge.`,
        );
        for (const handler of this.handlers.values()) {
          handler.markUnavailable();
        }
        return;
      }

      this.#consecutiveFailures += 1;
      const baseMs = this.config.pollingIntervalMinutes * 60 * 1000;
      const backoffFactor = Math.min(6, Math.pow(2, this.#consecutiveFailures - 1));
      const delayMs = Math.min(MAX_BACKOFF_MS, Math.round(baseMs * backoffFactor));

      this.#logWarn(
        `Failed to fetch EcoQube data (attempt ${this.#consecutiveFailures}): ${err instanceof Error ? err.message : String(err)}. Retrying in ${Math.round(delayMs / 60000)}m.`,
      );

      if (this.#consecutiveFailures >= 3) {
        for (const handler of this.handlers.values()) {
          handler.markUnavailable();
        }
      }

      this.#scheduleNext(delayMs);
    }
  }

  /**
   * Stops timers and clears in-memory session tokens on Homebridge shutdown.
   */
  shutdown() {
    this.#stopped = true;
    this.#clearTimer();
    if (this.#client) {
      this.#client.clearSession();
    }
  }

  #scheduleNext(delayMs) {
    if (this.#stopped) {
      return;
    }
    this.#clearTimer();
    this.#pollTimer = setTimeout(() => {
      void this.pollNow();
    }, delayMs);
    if (typeof this.#pollTimer.unref === 'function') {
      this.#pollTimer.unref();
    }
  }

  #clearTimer() {
    if (this.#pollTimer) {
      clearTimeout(this.#pollTimer);
      this.#pollTimer = null;
    }
  }

  #logInfo(msg) {
    this.rawLog.info(redactForLog(msg, this.#secrets));
  }

  #logWarn(msg) {
    this.rawLog.warn(redactForLog(msg, this.#secrets));
  }

  #logError(msg) {
    this.rawLog.error(redactForLog(msg, this.#secrets));
  }

  #logDebug(msg) {
    if (this.config && this.config.debugLogging) {
      this.rawLog.info(`[debug] ${redactForLog(msg, this.#secrets)}`);
    } else if (typeof this.rawLog.debug === 'function') {
      this.rawLog.debug(redactForLog(msg, this.#secrets));
    }
  }
}

module.exports = Object.freeze({
  EcoQubePlatform,
});
