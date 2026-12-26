# Smaranam

Smaranam is a lightweight, privacy-first Android website protection app. It uses local domain lists, deterministic URL rules, DNS-over-TLS upstreams and Accessibility-based browser/Google-app enforcement. It does not use AI, cloud classification, analytics or a remote filtering server.

## What it does

- Forces DNS SafeSearch mappings for Google, Bing, DuckDuckGo, Brave and Ecosia in the DNS path.
- Blocks adult domains and explicitly prohibited OTT/piracy websites using built-in and periodically updated community lists.
- Applies custom website blocks and the user's website allowlist locally.
- Quietly backs out of a blocked page. It does not show a branded blocking screen, overlay, alert or blocked-site notification.
- Updates community filter feeds daily by default, with weekly and manual options. Cached hash lists continue working offline.
- Keeps a local Accessibility fallback for supported browser URL bars and the native Google app when the filtered DNS path is degraded.

## Device-wide DNS

Smaranam offers a user-consented DNS-only Android VPN service. Android displays its VPN indicator and an ongoing notification while the tunnel is active. The tunnel routes DNS traffic through Smaranam; ordinary app traffic is not routed through it.

Smaranam tries filtered DNS-over-TLS providers first. If all filtered upstreams fail, it falls back to the physical network's DNS servers so ordinary DNS browsing can continue. In that degraded state, DNS-provider SafeSearch guarantees are lost and the Accessibility fallback blocks supported image-search surfaces.

The tunnel handles UDP DNS over IPv4 and IPv6 and blocks several common browser DNS-over-HTTPS resolver hostnames. It is not a universal firewall: custom or hard-coded DoH endpoints, direct-IP resolvers, DNS-over-TCP and traffic from apps that bypass Android DNS can still evade DNS-only enforcement. The browser/Google-app Accessibility layer is complementary, not a claim of full network coverage.

For reboot persistence, the user can select Smaranam as an Always-on VPN in Android VPN settings. Do not enable Android's lockdown option if preserving normal browsing during filtered-provider outages is more important than fail-closed behavior.

## Setup and access

- Enable Smaranam's Accessibility service to inspect supported browser URL bars and native Google app search surfaces.
- Start Device-wide DNS protection in Settings and accept Android's VPN consent prompt.
- Android 13+ requires notification permission for Smaranam to show the ongoing foreground-service notification.
- The application has no launcher icon. Add the Smaranam tile from Quick Settings edit mode to reopen the Settings page; the deep link `smaranam://settings` is also registered.

## Scope

Smaranam does not block installed apps, manage focus sessions, control YouTube playback, or perform AI-based scanning. The old app-blocking/focus UI and related manifest components are removed from the active app entry point. Website protection remains deterministic and on-device.

## Development and verification

Run `./gradlew :app:testDebugUnitTest` and `./gradlew :app:assembleDebug`. The branch's `Publish direct debug APK` workflow runs tests first, builds the current commit and publishes a standalone debug-signed APK as a GitHub Release asset.

A successful build does not prove device enforcement. The DNS tunnel, Android Always-on VPN behavior, OEM power management and app-specific DoH bypasses require real-device testing.

## Legacy feature isolation

The active app entry point contains only website-protection Settings. Legacy focus-session
records from earlier versions are not restored at startup, no session countdown loop is
started, and the Accessibility service does not reconcile focus schedules. YouTube Study
Mode is forced off in the website-protection service path.


## DNS endpoint maintenance and battery use

Smaranam keeps DNS-provider discovery separate from DNS enforcement. A quarterly GitHub Actions
workflow uses the Gemini API with Google Search grounding to find the latest official Family
DNS-over-TLS hostnames. The API key is stored only as the repository Actions secret
`GEMINI_API_KEY`; the Android app never contains the key, calls Gemini, or runs/downloads an AI model.
The workflow discovers an available current Gemini model dynamically rather than pinning the model
forever. It publishes a small JSON directory to the `dns-provider-directory` branch.

The app checks this directory at most every 90 days, and may try an emergency refresh if every
filtered provider fails. The app never trusts a model response directly: provider IDs and filtering
capabilities remain app-owned, candidate hostnames must belong to the corresponding provider domain,
the directory must cite official provider sources, and every changed endpoint must pass a real
DNS-over-TLS query with certificate and hostname verification. The last-known-good configuration is
kept if any check fails. Moving a provider to a completely new domain requires an app trust-policy
review; automatically trusting an arbitrary AI-suggested domain would be unsafe.

Battery use is kept low by using Android JobScheduler instead of polling loops. DNS health is checked
at most once per hour in an inexact, battery-not-low job. Filter-list downloads retain their daily or
weekly preference and are also delayed while the battery is low. Provider-directory discovery is
quarterly, uses exponential retry/backoff after failures, and only downloads a small JSON file to the
phone. No Gemini inference occurs on the device.
