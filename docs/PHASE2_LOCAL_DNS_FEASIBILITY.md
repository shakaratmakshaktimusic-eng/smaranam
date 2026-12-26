# Phase 2–4 Feasibility, India Mobile Networks & Architecture Report

> **Date**: 2026-12-26 | **Branch**: `feat/website-protection-safesearch`  
> **App**: Smaranam (`com.aistudio.aicontentguard.qvzmxr`, `minSdk = 24`, `targetSdk = 36`, `compileSdk = 36.1`)  
> **Hard Constraints**: Zero root, zero ADB/Shizuku, zero Device Owner/factory reset, zero `VpnService` (no persistent VPN key icon), zero paid domains/servers/hosting.

---

## 1. Executive Verdict

**`Android Private DNS → Smaranam 127.0.0.1:853 → upstream DoT` is NOT FEASIBLE on stock, unmodified Android under Smaranam's zero-privilege, zero-VPN, zero-cost constraints.**

Three independent OS/PKI walls block it:

1. **Privileged TCP Port 853 (`< 1024`)**: Linux enforces `net.ipv4.ip_unprivileged_port_start = 1024` per network namespace. Ordinary apps run in SELinux `untrusted_app` without `CAP_NET_BIND_SERVICE`, so `bind("127.0.0.1", 853)` fails with `EACCES` (`errno=13`). Android's Private DNS setting accepts only a hostname (no `:port` override). Verified on Linux DevBox `6.18.65` (`uid=1001`, sysctl `1024`, `PermissionError: [Errno 13]`); must still be confirmed on a real Android device via Smaranam's on-demand `LocalDotBindProbe`.
2. **System-Only CA Store & Unobtainable Free Public Cert for `127.0.0.1`**: Android's DoT client (`DnsTlsSocket.cpp` via BoringSSL) validates exclusively against the **system CA store** — user CAs and `network_security_config.xml` are ignored (`caCertificate` injection requires `AID_ROOT`). Let's Encrypt refuses `localhost` and reserved/loopback IP `127.0.0.1`. Shipping a DNS-01 domain certificate's private key inside an APK triggers mandatory **24-hour revocation** under CA/Browser Forum Baseline Requirements §4.9.1.1 (key compromise) and requires owning a domain.
3. **Strict-Mode Fail-Closed + Android Lifecycle Risk**: In Private DNS Strict Mode (`private_dns_mode=hostname`), Android never falls back to plaintext DNS during outages. Any process kill (LMK, Force Stop, OEM battery killers on Xiaomi/Vivo/OPPO/OnePlus/Samsung, Doze, or Android 14–16 background limits) would blackhole DNS device-wide.

> **Industry Precedent**: Even CleanBrowsing's official Android app does **not** run a local port-853 DoT bridge on Android 9+; it targets `family-filter-dns.cleanbrowsing.org` directly in system Private DNS settings.

---

## 2. The Real-World India Mobile-Network Problem

On weak village/rural mobile connections across India (Jio, Airtel, Vi, BSNL):

- When Android Private DNS is set to **Strict (`hostname`)**, **every** DNS lookup fails closed if TCP/853 (or DoH3 on UDP/443) drops, stalls on packet loss, or hits a captive portal — even while the carrier's local UDP:53 DNS still responds. The phone appears completely offline.
- When **Automatic (`opportunistic`)** is set, Android silently drops back to plaintext carrier UDP:53 whenever encrypted DNS stalls — silently losing network-level adult/piracy filtering and DNS SafeSearch with zero warning to the user.
- **IPv6-only / NAT64 note (e.g. Reliance Jio)**: Live DNS probing on 2026-12-26 confirmed that **`family-filter-dns.cleanbrowsing.org` publishes NO `AAAA` record**, and CleanBrowsing strips IPv6 `AAAA` answers for `www.bing.com`. Additionally, `safe.duckduckgo.com`, `forcesafe.search.brave.com`, and `safesearch.pixabay.com` publish no `AAAA` records. On IPv6-only carriers without reliable NAT64/DNS64, `family.adguard-dns.com` (which publishes `AAAA` records) may connect more reliably — **test both on a real Indian SIM before choosing your daily default**.

---

## 3. Exact Android Platform Conflict

Android intentionally prohibits ordinary, unprivileged applications from simultaneously:
- Silently rewriting system Private DNS (`private_dns_mode` / `private_dns_specifier`), **and**
- Intercepting or failing over all device DNS queries at the OS level,

without **one** of: `VpnService` (persistent VPN key icon), `WRITE_SECURE_SETTINGS` (ADB/Shizuku/root), Device Owner / MDM (factory reset), or a paid remote multi-upstream DNS proxy with its own public domain & TLS cert.

Smaranam **refuses** to violate those constraints silently. Instead, it implements the **closest honest zero-privilege compromise**:
1. Guide the user once to copy a free filtered Private DNS endpoint (`family-filter-dns.cleanbrowsing.org` primary, `family.adguard-dns.com` alternative) into **Settings → Network & internet → Private DNS** — zero VPN icon, zero root, zero cost.
2. Monitor `ConnectivityManager.NetworkCallback` + `LinkProperties` (`isPrivateDnsActive()`, `privateDnsServerName`, `dnsServers`, read-only) and run **real outbound RFC 7858 DoT probes** (`A www.google.com`, checking `NOERROR` + SafeSearch VIP `216.239.38.120`, NOT ping/TCP connect).
3. Maintain a pure-Kotlin failover/recovery state machine (`DnsUpstreamSelector`), TTL + RFC 8767 serve-stale cache (`DnsResponseCache`), upstream-independent SafeSearch rewriter (`DnsSafeSearchRewriter`), and isolated unprivileged-port PoC proxy (`LocalDotBridgeServer`, default `127.0.0.1:0`, **never auto-started on port 853**).
4. Whenever Private DNS is Off, Automatic, unknown, or the configured provider fails DoT probes, `ProtectionModeCoordinator` **automatically activates `EMERGENCY_ACCESSIBILITY_FALLBACK`**:
   - Blocks Google Images / Lens / image-search surfaces in the native Google App and supported browsers.
   - Continues SafeSearch URL redirects (`&safe=active&ssui=on` with `.setPackage(pkg)` + redirect-loop suppression), settings-tamper blocking, always-on `ADULT` / OTT / piracy / custom domain blocking via `WebPolicyEngine`.
   - Clearly distinguishes `Network Private DNS` from `Accessibility Emergency Fallback` in Settings UI.
   - Automatically relaxes emergency image-search blocking once Private DNS recovers.

---

## 4. Comparison of All Alternatives on Ordinary Android

| Alternative | Failover / ISP Fallback? | Device-Wide SafeSearch? | No VPN Icon? | Zero Root/ADB/Reset/Cost? | Verdict |
|---|---|---|---|---|---|
| **1. `127.0.0.1:853` local DoT bridge** | Would be ideal | Yes (if possible) | Yes | Fails OS rules | **Impossible on stock Android** (port `<1024`, system CA store, fail-closed kill risk). Retained only as isolated JVM PoC (`LocalDotBridgeServer` on port `0`). |
| **2. `WRITE_SECURE_SETTINGS` auto-switch** | Could toggle Private DNS | Yes | Yes | **No** (requires ADB, Shizuku, or root to grant) | **Rejected** — violates hard zero-ADB/Shizuku/root constraint. |
| **3. Private DNS `opportunistic` ("Automatic") vs `hostname` ("Strict")** | Auto falls back silently to carrier DNS; Strict blackholes on outage | Auto: no (drops on ISP DNS); Strict: yes (for known providers) | Yes | Yes | **Partial** — Strict is the right baseline when signal is stable; Automatic causes silent filter loss on Jio/Airtel/Vi/BSNL stalls. |
| **4. Free multi-provider / anycast DNS** | **Anycast ≠ cross-provider failover** (provider-wide outage still drops Strict Mode) | Varies (see §5) | Yes | Yes | **Primary network layer** (CleanBrowsing Family / AdGuard Family), paired with Smaranam health probing + Phase 5 fallback. |
| **5. Local `VpnService` DNS tunnel** | Full failover + ISP fallback + SafeSearch | Yes (all apps obeying OS DNS) | **No** (mandatory VPN key icon) | Yes | **Rejected** — persistent VPN indicator explicitly forbidden. |
| **6. Device Owner / MDM** | Policy control (`global_private_dns_mode`) | Yes | Yes | **No** (requires factory reset provisioning) | **Rejected** — violates no-factory-reset constraint. |
| **7. Accessibility Settings-UI automation** (CleanBrowsing precedent) | Fragile | Yes (sets hostname) | Yes | Yes, but Play-policy & OEM fragility risk | **Rejected for silent auto-switching** — OEM Settings UI layouts break silently and Play restricts non-accessibility automation. Replaced by guided copy + Settings intent. |
| **8. Browser SafeSearch URL params/cookies vs DNS** | Independent of DoT outage | **No** (client-side only; bypassable by native apps, DoH, incognito cookies) | Yes | Yes | **Secondary layer only** — Chrome *Automatic* Secure DNS preserves Android Private DNS; Firefox honors `use-application-dns.net` canary on Default (not Increased/Max); Opera/Aloha built-in VPN & Tor bypass both DNS and URL layers. |

---

## 5. Free DoT Provider Matrix (Live-Probed 2026-12-26)

| Property | CleanBrowsing Family | AdGuard Family | Cloudflare Family |
|---|---|---|---|
| **DoT Hostname** | `family-filter-dns.cleanbrowsing.org` | `family.adguard-dns.com` | `family.cloudflare-dns.com` |
| **IPv4 / IPv6** | `185.228.168.168`, `.169.168` / `2a0d:2a00:1::`, `:2::` (**NO `AAAA` on hostname!**) | `94.140.14.15`, `.15.16` / `2a10:50c0::bad1:ff`, `:bad2:ff` | `1.1.1.3`, `1.0.0.3` / `2606:4700:4700::1113`, `::1003` |
| **SNI Required?** | No | No (IPv4 in SAN) | **YES** (`1.1.1.3` missing from TLS SAN!) |
| **SafeSearch Guaranteed?** | **Yes** (Google/Bing `www`/DDG/Brave/Ecosia) | **Yes** (Google/Bing `www`+`edgeservices`/DDG/Brave/Ecosia/Pixabay) | **No** (undocumented; observed working 2026-12-26 on Google/Bing/DDG only) |
| **YouTube Restricted Mode** | **Moderate** (`216.239.38.119`) | **Moderate** (`restrictmoderate.youtube.com`) | **OFF** |
| **Adult / Piracy / Mixed** | Adult ✓, Piracy ✓, Reddit blocked | Adult ✓, Piracy ✗, Reddit allowed | Adult ✓, Piracy ✓, Reddit allowed |
| **Firefox Canary** | `NXDOMAIN` (blocks Default DoH) | `REFUSED` (blocks Default DoH) | `NOERROR` (does **not** block) |
| **Important Caveats** | Strips `www.bing.com` IPv6; no hostname `AAAA` | Sinkhole `94.140.14.35` triggers cert error on HSTS | Do not rely on for SafeSearch or YT Restricted Mode |

**Verified DNS SafeSearch Caveats**:
- **Bing**: Live `strict.bing.com` resolves to `150.171.27.16`/`28.16` — **never** hardcode stale doc IP `204.79.197.220`; `DnsSafeSearchRewriter` emits `CNAME strict.bing.com` only.
- **Google**: `forcesafesearch.google.com` (`216.239.38.120` / `2001:4860:4802:32::78`); `DnsSafeSearchRewriter` strips `TYPE 65` (`HTTPS`) so clients cannot bypass via `ipv4hint`/`ech`. Non-`www` hosts (`accounts.google.com`, `www.googleapis.com`, `suggestqueries.google.com`, `play.google.com`) are never remapped.
- **Brave**: Exact `search.brave.com` only — never override `cdn.search.brave.com` or `imgs.search.brave.com`.
- **YouTube Policy Conflict**: `ContentProtectionModels.kt:9` excludes YouTube from URL-layer SafeSearch, whereas CleanBrowsing/AdGuard Family enforce YouTube **Moderate** at DNS level. `DnsSafeSearchRewriter` defaults `youtubePolicy = OFF` and exposes `OFF`/`MODERATE`/`STRICT` cleanly; never remaps `youtube.com` apex, `youtu.be`, or `s.ytimg.com`.

---

## 6. Manifest Permission Audit (`app/src/main/AndroidManifest.xml`)

| Permission | Status | Exact Purpose |
|---|---|---|
| `INTERNET` | Kept | Filter-list HTTPS sync & outbound RFC 7858 DoT health probes |
| `ACCESS_NETWORK_STATE` | Kept (actively used) | `PrivateDnsStatusMonitor` (`ConnectivityManager.NetworkCallback` + `LinkProperties`) |
| `RECEIVE_BOOT_COMPLETED` | Kept | Boot reconciliation + `FilterListSyncJobService` persistence |
| `POST_NOTIFICATIONS` | Kept | Protection / session alerts |
| `FOREGROUND_SERVICE` / `FOREGROUND_SERVICE_SPECIAL_USE` | Kept (legacy focus-session) | `FreedomMonitorService` active focus-session monitoring |
| `KILL_BACKGROUND_PROCESSES` | Kept (legacy focus-session) | Evicting blocked apps during focus sessions / OTT blocking |
| `ACCESS_NOTIFICATION_POLICY` | Kept (legacy focus-session) | Optional Do Not Disturb during focus sessions |
| `SCHEDULE_EXACT_ALARM` | Kept (legacy focus-session) | Scheduled focus sessions (`Later` / `Recurring`) |
| `SYSTEM_ALERT_WINDOW` | **REMOVED** | Unnecessary: `TYPE_ACCESSIBILITY_OVERLAY` is primary; overlay permission was unused for core website protection |
| `BIND_VPN_SERVICE` / `WRITE_SECURE_SETTINGS` / `QUERY_ALL_PACKAGES` | **Absent** | Explicitly forbidden by project constraints |

---

## 7. Real-Device Verification Checklist (Cannot Run on Headless DevBox)

1. Install `app-debug.apk` on a physical Android device (Android 13+ sideloads require App Info → *Allow restricted settings* before enabling Accessibility).
2. Open **Smaranam → Settings → Website & SafeSearch DNS** and tap **Run DoT & Port 853 Diagnostic**: record exact `LocalDotBindProbe` exception (expected `BindException` / `EACCES`), Private DNS status, and reachable DoT providers.
3. Configure **Settings → Network & internet → Private DNS** to `family-filter-dns.cleanbrowsing.org` (and test `family.adguard-dns.com` separately on IPv6-only Jio/Airtel/Vi/BSNL SIMs). Confirm Smaranam transitions to `Network Private DNS`.
4. Verify SafeSearch at `google.com/safesearch`, `bing.com`, `duckduckgo.com`, `search.brave.com`, and in the **native Google App** + Chrome + Firefox + Samsung Internet + Edge (also check `images.google.*` / Lens behavior and `youtube.com/check_content_restrictions`).
5. Toggle Private DNS to **Off** and **Automatic**: confirm Smaranam switches to `Accessibility Emergency Fallback` and blocks Google Images / image-search surfaces while keeping adult/piracy/OTT blocking active; re-enable Strict Private DNS and confirm automatic recovery.
6. Test weak mobile signal / airplane toggle, captive portal Wi-Fi, device reboot (including pre-unlock `LOCKED_BOOT_COMPLETED` Direct Boot), Doze, OEM battery killers, and expired focus session after reboot.
7. Verify bypass awareness: Chrome manual custom DoH, Firefox Increased/Max DoH, Opera/Aloha built-in VPN, Tor Browser.

---

## 8. GitHub Actions & Release Signing Status

From audited CI run `51896678807` (`.github/workflows/android-ci.yml`):
- **Root cause of red CI on `main`**: Missing repository secrets `KEYSTORE_BASE64`, `STORE_PASSWORD`, `KEY_PASSWORD` (`total_count: 0`). Unit tests (`:app:testDebugUnitTest`, 49 tests at baseline) passed in `2m 9s`; failure occurred exclusively at step 9 (*Validate and restore permanent release signing key*).
- **Additional findings (not modified here to respect workflow/signingConfigs guardrails)**:
  - Hardcoded key alias `"upload"` in `app/build.gradle.kts:32` and `android-ci.yml:85`.
  - Secrets exported to `$GITHUB_ENV` instead of step-scoped `env:`.
  - Decoded keystore placed in `$GITHUB_WORKSPACE` instead of `$RUNNER_TEMP` with no `if: always()` cleanup.
  - Deprecated `actions/setup-java@v4` and Node 20 runtime actions (`actions/checkout@v4`).
  - `app/proguard-rules.pro` is empty and `:app:assembleRelease` has never run in CI.
  - Debug APK build runs only on `pull_request` (not `push` to `main`).
