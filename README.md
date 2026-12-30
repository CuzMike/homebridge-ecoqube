# homebridge-ecoqube

[![certified-by-homebridge](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/homebridge/plugins/latest/assets/badges/homebridge-ecoqube.json&style=flat&logo=homebridge&logoColor=white&label=)](https://github.com/homebridge/plugins/wiki/Certified-by-Homebridge)

A **security-hardened, zero-dependency** Homebridge plugin for **Ecosense EcoQube** radon monitors.

Exposes each EcoQube device to Apple Home as an **Air Quality Sensor** (with optional numeric radon display via PM2.5 density and an optional High Radon Alert Contact Sensor).

## Security Hardening Design

- **Zero runtime or build dependencies (`dependencies: {}`, `devDependencies: {}`):** Uses only Node.js built-in modules (`node:crypto`, native `BigInt`, `fetch`, `AbortSignal.timeout`). Zero npm supply-chain attack surface and zero transitive packages.
- **No plaintext password transmission:** Implements Amazon Cognito **SRP-6a (`USER_SRP_AUTH`)** locally so your Ecosense password is never transmitted over the network (even inside TLS).
- **Strict HTTPS & pinned endpoints:** Only contacts two hardcoded HTTPS endpoints (`cognito-idp.us-west-2.amazonaws.com` and `api.cloud.ecosense.io/api/v1/device`).
- **Anti-redirect token protection:** Every HTTP call uses `redirect: 'error'` so bearer tokens can never be forwarded to another host via HTTP redirects.
- **Strict response caps & Content-Type checks:** Streams and caps upstream JSON bodies (256 KiB for Cognito, 1 MiB for device data) and validates `Content-Type` to prevent memory exhaustion or malformed payload attacks.
- **Strict PII allowlist & log redaction:** Personal fields returned by the cloud API (`email`, `external_ip`, `wifi_name`, `geohash`, `geo_cdnt`, `device_location`) are immediately dropped on ingest and never stored in Homebridge cache or logged. All log lines are scrubbed for passwords, emails, JWTs, Bearer tokens, and control characters.
- **Private credential & token isolation:** Passwords and JWT/refresh tokens are stored exclusively in JS private class fields (`#password`, `#idToken`, `#refreshToken`), never exposed on `platform.config` or written to disk, and cleared on shutdown.
- **Account lockout protection:** Fatal Cognito authentication errors (`NotAuthorizedException`, `UserNotFoundException`, MFA/new-password challenges) immediately halt automatic polling instead of repeatedly retrying.
- **Optional environment-variable secret:** You can leave `password` blank in `config.json` and pass `ECOQUBE_PASSWORD` via a root-only systemd drop-in (`chmod 600`) if you prefer keeping secrets out of `config.json`.

## Apple Home Mapping

Because Apple HomeKit does not define a native Radon characteristic, EcoQube readings are mapped to an **Air Quality Sensor**:

| Radon (`pCi/L`, all 4 thresholds configurable) | Apple Home Air Quality |
| --- | --- |
| `< 1.0` (`excellentThreshold`) | Excellent |
| `1.0 – 1.99` (`goodThreshold`) | Good |
| `2.0 – 2.69` (`warnThreshold`) | Fair |
| `2.7 – 3.99` (`warnThreshold` to `alarmThreshold`) | Inferior |
| `≥ 4.0` (`alarmThreshold`, EPA action level) | Poor |
| `0` / Initializing | Unknown (Fault) |

- **PM2.5 Density proxy (enabled by default):** Shows the numeric radon value in the Air Quality sensor details. Use **PM2.5 Display Scale Multiplier** (`1x`, `10x`, or `100x`) if you want decimal precision in Apple Home's whole-number UI (e.g. `10x` shows `1.5 pCi/L` as `15` without changing Air Quality ratings or thresholds).
- **High Radon Alert Sensor (optional):** Exposes a Contact Sensor that opens (`CONTACT_NOT_DETECTED`) whenever radon reaches or exceeds your `alarmThreshold`, making instant Apple Home notifications simple to set up.

## Running Tests Locally

```bash
npm test
```

## Installation

### Via Homebridge UI (Recommended)
1. Search for **`homebridge-ecoqube`** in the Homebridge UI **Plugins** tab and click **Install**.
2. Open **Settings**, enter your Ecosense **Email** and **Password**, and adjust units/thresholds if desired.
3. Recommended: click the wrench icon → **Bridge Settings → Enable Child Bridge** so the plugin runs in its own isolated OS process, restart Homebridge, and pair the child bridge QR code in Apple Home.

### Manual / Local Tarball Install
1. Run `npm pack` to build `homebridge-ecoqube-1.2.3.tgz` and copy it to your Homebridge host.
2. Install offline with `--ignore-scripts` (zero dependencies):
   ```bash
   sudo -u homebridge env PATH="/opt/homebridge/bin:$PATH" /opt/homebridge/bin/node /opt/homebridge/bin/npm install --prefix /var/lib/homebridge --ignore-scripts --offline --no-audit /path/to/homebridge-ecoqube-1.2.3.tgz
   ```
3. Harden `/var/lib/homebridge/config.json` permissions so only `homebridge` can read it:
   ```bash
   sudo chown homebridge:homebridge /var/lib/homebridge/config.json
   sudo chmod 600 /var/lib/homebridge/config.json
   ```
4. Restart Homebridge:
   ```bash
   sudo systemctl restart homebridge
   ```

## Disclaimer

This is an unofficial community plugin and is not affiliated with or endorsed by Ecosense. It communicates with the Ecosense cloud API using standard email/password accounts (accounts with mandatory 2FA/SSO are not supported) and may break if Ecosense changes its cloud endpoints.
