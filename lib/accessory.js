'use strict';

const {
  AIR_QUALITY,
  isDeviceFresh,
  mapRadonToAirQuality,
  toDisplayUnit,
  toPm25ProxyValue,
} = require('./radon');
const { sanitizeHomeKitName } = require('./security');

const HIGH_RADON_SUBTYPE = 'high-radon-alert';

/**
 * Manages a single EcoQube accessory in Homebridge / Apple Home.
 */
class EcoQubeAccessory {
  #lastAlertState = null;

  /**
   * @param {import('./platform').EcoQubePlatform} platform
   * @param {any} accessory Homebridge PlatformAccessory
   */
  constructor(platform, accessory) {
    this.platform = platform;
    this.accessory = accessory;

    const { Service, Characteristic, HapStatusError, HAPStatus } = platform.api.hap;
    this.Service = Service;
    this.Characteristic = Characteristic;
    this.HapStatusError = HapStatusError;
    this.HAPStatus = HAPStatus;

    const meta = accessory.context.device || {};
    const serial = typeof meta.serialNumber === 'string' && meta.serialNumber ? meta.serialNumber : 'Unknown';
    const model = typeof meta.model === 'string' && meta.model ? meta.model : 'EcoQube';
    const firmware = typeof meta.firmwareVersion === 'string' && meta.firmwareVersion ? meta.firmwareVersion : 'Unknown';

    // Accessory Information service
    this.infoService = accessory.getService(Service.AccessoryInformation)
      || accessory.addService(Service.AccessoryInformation);
    this.infoService
      .setCharacteristic(Characteristic.Manufacturer, 'Ecosense')
      .setCharacteristic(Characteristic.Model, model)
      .setCharacteristic(Characteristic.SerialNumber, serial)
      .setCharacteristic(Characteristic.FirmwareRevision, firmware);

    // Primary Air Quality Sensor service
    this.airQualityService = accessory.getService(Service.AirQualitySensor)
      || accessory.addService(Service.AirQualitySensor, accessory.displayName);
    this.airQualityService.setCharacteristic(Characteristic.Name, accessory.displayName);

    // Ensure PM2.5 proxy characteristic matches user preference
    if (!platform.config.exposeNumericAsPm25 && this.airQualityService.testCharacteristic(Characteristic.PM2_5Density)) {
      const char = this.airQualityService.getCharacteristic(Characteristic.PM2_5Density);
      this.airQualityService.removeCharacteristic(char);
    }

    // Optional High Radon Alert Contact Sensor (ContactSensorState = CONTACT_NOT_DETECTED when >= alarm)
    const existingAlert = accessory.getServiceById(Service.ContactSensor, HIGH_RADON_SUBTYPE);
    if (platform.config.exposeHighRadonAlertSensor) {
      const alertName = sanitizeHomeKitName(`${accessory.displayName} High Radon`, 'EcoQube High Radon');
      this.alertService = existingAlert
        || accessory.addService(Service.ContactSensor, alertName, HIGH_RADON_SUBTYPE);
      this.alertService.setCharacteristic(Characteristic.Name, alertName);

      // Show "No Response" until the first real radon reading arrives rather than
      // falsely reporting the sensor as closed (safe).
      const contactChar = this.alertService.getCharacteristic(Characteristic.ContactSensorState);
      if (contactChar && typeof contactChar.onGet === 'function') {
        contactChar.onGet(() => {
          if (this.#lastAlertState === null) {
            throw this.#noResponseError();
          }
          return this.#lastAlertState;
        });
      }
      const noResp = this.#noResponseError();
      if (noResp) {
        this.alertService.updateCharacteristic(Characteristic.ContactSensorState, noResp);
      }
    } else {
      if (existingAlert) {
        accessory.removeService(existingAlert);
      }
      this.alertService = null;
    }
  }

  /**
   * Updates HomeKit characteristics from an allowlisted, sanitized device record.
   *
   * @param {{
   *   serialNumber: string,
   *   displayName: string,
   *   firmwareVersion: string,
   *   model: string,
   *   radonBq: number | null,
   *   pollingPeriodMinutes: number,
   *   lastMeasurementMs: number | null
   * }} device
   * @param {number} [nowMs]
   */
  updateFromDevice(device, nowMs = Date.now()) {
    const { Characteristic } = this;
    const {
      unit,
      excellentThreshold,
      goodThreshold,
      warnThreshold,
      alarmThreshold,
      exposeNumericAsPm25,
      pm25Scale,
    } = this.platform.config;

    // Keep only non-sensitive metadata in cached accessory context
    const prev = this.accessory.context.device || {};
    const nextMeta = {
      serialNumber: device.serialNumber,
      displayName: device.displayName,
      firmwareVersion: device.firmwareVersion,
      model: device.model,
    };
    const metaChanged = prev.serialNumber !== nextMeta.serialNumber
      || prev.displayName !== nextMeta.displayName
      || prev.firmwareVersion !== nextMeta.firmwareVersion
      || prev.model !== nextMeta.model;
    this.accessory.context.device = nextMeta;
    if (metaChanged && typeof this.platform.api.updatePlatformAccessories === 'function') {
      this.platform.api.updatePlatformAccessories([this.accessory]);
    }

    this.infoService
      .updateCharacteristic(Characteristic.Model, device.model)
      .updateCharacteristic(Characteristic.SerialNumber, device.serialNumber)
      .updateCharacteristic(Characteristic.FirmwareRevision, device.firmwareVersion);

    const fresh = isDeviceFresh(device.lastMeasurementMs, device.pollingPeriodMinutes, nowMs);
    const displayValue = toDisplayUnit(device.radonBq, unit);
    const hasReading = displayValue !== null;
    const airQuality = hasReading
      ? mapRadonToAirQuality(displayValue, {
        excellentThreshold,
        goodThreshold,
        warnThreshold,
        alarmThreshold,
      })
      : AIR_QUALITY.UNKNOWN;

    this.airQualityService.updateCharacteristic(Characteristic.AirQuality, airQuality);
    this.airQualityService.updateCharacteristic(Characteristic.StatusActive, fresh);
    this.airQualityService.updateCharacteristic(
      Characteristic.StatusFault,
      fresh && hasReading
        ? Characteristic.StatusFault.NO_FAULT
        : Characteristic.StatusFault.GENERAL_FAULT,
    );

    if (exposeNumericAsPm25) {
      this.airQualityService.updateCharacteristic(
        Characteristic.PM2_5Density,
        toPm25ProxyValue(displayValue, pm25Scale),
      );
    }

    const highRadon = hasReading ? displayValue >= alarmThreshold : null;

    if (this.alertService) {
      if (hasReading) {
        const nextState = highRadon
          ? Characteristic.ContactSensorState.CONTACT_NOT_DETECTED
          : Characteristic.ContactSensorState.CONTACT_DETECTED;
        this.#lastAlertState = nextState;
        this.alertService.updateCharacteristic(Characteristic.ContactSensorState, nextState);
      } else if (this.#lastAlertState === null) {
        // Never received a real reading yet — keep showing "No Response"
        const noResp = this.#noResponseError();
        if (noResp) {
          this.alertService.updateCharacteristic(Characteristic.ContactSensorState, noResp);
        }
      }
      // If a real reading was previously received (e.g. high radon alert is open)
      // and the monitor temporarily reports 0 / null while restarting, intentionally
      // preserve the previous ContactSensorState instead of clearing it to closed.

      this.alertService.updateCharacteristic(Characteristic.StatusActive, fresh);
      this.alertService.updateCharacteristic(
        Characteristic.StatusFault,
        fresh && hasReading
          ? Characteristic.StatusFault.NO_FAULT
          : Characteristic.StatusFault.GENERAL_FAULT,
      );
    }

    return {
      displayValue,
      airQuality,
      fresh,
      highRadon,
    };
  }

  /**
   * Marks the accessory faulted/inactive when polling fails or the device is missing.
   */
  markUnavailable() {
    const { Characteristic } = this;
    this.airQualityService.updateCharacteristic(Characteristic.StatusActive, false);
    this.airQualityService.updateCharacteristic(
      Characteristic.StatusFault,
      Characteristic.StatusFault.GENERAL_FAULT,
    );

    if (this.alertService) {
      this.alertService.updateCharacteristic(Characteristic.StatusActive, false);
      this.alertService.updateCharacteristic(
        Characteristic.StatusFault,
        Characteristic.StatusFault.GENERAL_FAULT,
      );
    }
  }

  #noResponseError() {
    if (typeof this.HapStatusError === 'function' && this.HAPStatus) {
      return new this.HapStatusError(this.HAPStatus.SERVICE_COMMUNICATION_FAILURE);
    }
    return new Error('No radon reading available yet');
  }
}

module.exports = Object.freeze({
  EcoQubeAccessory,
  HIGH_RADON_SUBTYPE,
});
