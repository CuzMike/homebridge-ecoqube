'use strict';

const { PLATFORM_NAME } = require('./lib/constants');
const { EcoQubePlatform } = require('./lib/platform');

/**
 * Homebridge plugin entrypoint (compatible with Homebridge v1.8+ and v2.x).
 *
 * @param {any} api Homebridge API instance
 */
module.exports = (api) => {
  api.registerPlatform(PLATFORM_NAME, EcoQubePlatform);
};
