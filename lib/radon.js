'use strict';

const { BQ_PER_PCIL } = require('./constants');

// Standard HAP AirQuality enum values
const AIR_QUALITY = Object.freeze({
  UNKNOWN: 0,
  EXCELLENT: 1,
  GOOD: 2,
  FAIR: 3,
  INFERIOR: 4,
  POOR: 5,
});

/**
 * Converts a radon reading from Bq/m^3 to the configured display unit.
 *
 * @param {number | null} radonBq
 * @param {'pcil' | 'bqm3'} unit
 * @returns {number | null}
 */
function toDisplayUnit(radonBq, unit) {
  if (radonBq === null || !Number.isFinite(radonBq) || radonBq <= 0) {
    return null;
  }
  if (unit === 'bqm3') {
    return Math.round(radonBq * 10) / 10;
  }
  return Math.round((radonBq / BQ_PER_PCIL) * 100) / 100;
}

/**
 * Maps a radon concentration (in the configured display unit) to a HomeKit
 * AirQuality enum value using explicit configurable thresholds.
 *
 * - null / invalid             -> UNKNOWN (0)
 * - < excellentThreshold       -> EXCELLENT (1)  (default < 1.0 pCi/L)
 * - < goodThreshold            -> GOOD (2)       (default 1.0 - 1.99 pCi/L)
 * - < warnThreshold            -> FAIR (3)       (default 2.0 - 2.69 pCi/L)
 * - < alarmThreshold           -> INFERIOR (4)   (default 2.7 - 3.99 pCi/L)
 * - >= alarmThreshold          -> POOR (5)       (default >= 4.0 pCi/L EPA action level)
 *
 * @param {number | null} displayValue
 * @param {{
 *   excellentThreshold: number,
 *   goodThreshold: number,
 *   warnThreshold: number,
 *   alarmThreshold: number
 * }} thresholds
 * @returns {number}
 */
function mapRadonToAirQuality(displayValue, thresholds) {
  if (displayValue === null || !Number.isFinite(displayValue) || displayValue <= 0) {
    return AIR_QUALITY.UNKNOWN;
  }
  const { excellentThreshold, goodThreshold, warnThreshold, alarmThreshold } = thresholds;
  if (displayValue >= alarmThreshold) {
    return AIR_QUALITY.POOR;
  }
  if (displayValue >= warnThreshold) {
    return AIR_QUALITY.INFERIOR;
  }
  if (displayValue >= goodThreshold) {
    return AIR_QUALITY.FAIR;
  }
  if (displayValue >= excellentThreshold) {
    return AIR_QUALITY.GOOD;
  }
  return AIR_QUALITY.EXCELLENT;
}

/**
 * Formats a radon reading for HAP PM2_5Density characteristic (valid range 0..1000).
 * Optional scale (1, 10, or 100) preserves decimal precision in Apple Home's
 * whole-number UI (e.g. 1.5 pCi/L * 10 -> 15).
 *
 * @param {number | null} displayValue
 * @param {1 | 10 | 100} [scale]
 * @returns {number}
 */
function toPm25ProxyValue(displayValue, scale = 1) {
  if (displayValue === null || !Number.isFinite(displayValue) || displayValue <= 0) {
    return 0;
  }
  const safeScale = (scale === 10 || scale === 100) ? scale : 1;
  const scaled = displayValue * safeScale;
  const rounded = safeScale === 1
    ? Math.round(scaled * 10) / 10
    : Math.round(scaled);
  return Math.min(1000, Math.max(0, rounded));
}

/**
 * Determines whether a device has uploaded fresh data within 3x its upload
 * period (minimum 30-minute grace window).
 *
 * @param {number | null} lastMeasurementMs
 * @param {number} pollingPeriodMinutes
 * @param {number} [nowMs]
 * @returns {boolean}
 */
function isDeviceFresh(lastMeasurementMs, pollingPeriodMinutes, nowMs = Date.now()) {
  if (lastMeasurementMs === null || !Number.isFinite(lastMeasurementMs)) {
    return false;
  }
  const windowMinutes = Math.max(30, pollingPeriodMinutes * 3);
  const ageMs = nowMs - lastMeasurementMs;
  // Reject wildly future-dated timestamps (> 10 minutes ahead) too
  return ageMs >= -(10 * 60 * 1000) && ageMs <= windowMinutes * 60 * 1000;
}

module.exports = Object.freeze({
  AIR_QUALITY,
  toDisplayUnit,
  mapRadonToAirQuality,
  toPm25ProxyValue,
  isDeviceFresh,
});
