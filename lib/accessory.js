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
  /**
   * @param {import('./platform').EcoQubePlatform} platform
   * @param {any} accessory Homebridge PlatformAccessory
   */
  constructor(platform, accessory) {
    this.platform = platform;
    this.accessory = accessory;

    const { Service, Characteristic } = platform.api.hap;
    this.Service = Service;
    this.Characteristic = Characteristic;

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

    if (this.alertService) {
      const highRadon = hasReading && displayValue >= alarmThreshold;
      this.alertService.updateCharacteristic(
        Characteristic.ContactSensorState,
        highRadon
          ? Characteristic.ContactSensorState.CONTACT_NOT_DETECTED
          : Characteristic.ContactSensorState.CONTACT_DETECTED,
      );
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
      highRadon: hasReading && displayValue >= alarmThreshold,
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
}

module.exports = Object.freeze({
  EcoQubeAccessory,
  HIGH_RADON_SUBTYPE,
});
