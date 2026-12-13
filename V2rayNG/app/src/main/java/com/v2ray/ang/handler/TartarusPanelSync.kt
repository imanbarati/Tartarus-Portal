package com.v2ray.ang.handler

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.UrlContentRequest
import com.v2ray.ang.dto.entities.SubscriptionItem
import com.v2ray.ang.util.HttpUtil
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.LogUtil
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.Locale
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

/**
 * Tartarus Portal: fetches the server list from the Phantom VPN admin panel and
 * turns it into PattNG profiles.
 *
 * The panel is the web admin Matin already uses. The app reaches it through
 * https://tartarus.cv/ (Matin's domain on the Holland server, reverse-proxying
 * to the panel Worker) because workers.dev is filtered in Iran and the list
 * must refresh without a VPN (2026-12-11). The app fetches the LITE config
 * (GET /api/config-lite, a few KB): the full /api/config inlined every free
 * server's .ovpn and reached 1.3 MB, which stalled half-loaded on Matin's
 * filtered line; lite free entries are metadata + host only and the one
 * .ovpn a connect needs is fetched on demand. Premium servers are gated by
 * a license code (?license=): without a valid code the panel serves only
 * the free-tier premium servers Matin marked — the rest never reach the
 * device. Each premium server is the exact
 * proxy URI Matin pasted (vless:// / trojan:// / vmess:// ...), stored
 * verbatim in the entry's `uri` field, and the app imports that URI directly
 * through the existing [AngConfigManager.importBatchConfig] and the existing
 * VlessFmt/TrojanFmt/... parsers — no conversion, so nothing can be lost.
 * The free VPN Gate servers are cached on device and shown in the FreeGate
 * tab (SoftEther connects to the entry's `host`; OpenVPN fetches the .ovpn
 * on demand). A presence heartbeat (POST /api/heartbeat, anonymous device
 * id) powers the online-users count in the panel and the app.
 *
 * The sing-box `outbound` next to the URI is only a parsed preview for the
 * admin UI. It is NOT used to build a profile when `uri` exists: the old
 * URI -> sing-box -> URI round trip was lossy (spiderX / encryption / flow /
 * transport could be mangled or dropped) and a panel server could say
 * "Connected" while passing no traffic. Entries without a `uri` (added as
 * raw sing-box JSON, which has no URI) still go through the legacy
 * [premiumEntryToUri] conversion, clearly marked as such.
 *
 * The core/Xray connect path is untouched: a fetched server is just a normal
 * profile once it lands in the store.
 */
object TartarusPanelSync {

    /**
     * The lite panel endpoint (metadata-only free list, a few KB — the
     * full config stalled on filtered lines). The stored license code,
     * when one exists, rides along as ?license= (see [panelConfigUrl]).
     */
    const val PANEL_CONFIG_URL = "https://tartarus.cv/api/config-lite"

    /** One free server's .ovpn, fetched on demand for the OpenVPN engine. */
    const val PANEL_OVPN_URL = "https://tartarus.cv/api/vpngate/ovpn"

    /** Official VPN Gate volunteer feed used by the vpngate-auto-sub project. */
    const val VPNGATE_API_URL = "https://www.vpngate.net/api/iphone/"
    val VPNGATE_DEFAULT_COUNTRIES: Set<String> = setOf("JP", "KR")
    private const val VPNGATE_MAX_RESPONSE_CHARS = 12 * 1024 * 1024

    /** Presence heartbeat (online-users count; 5-minute TTL panel-side). */
    const val PANEL_HEARTBEAT_URL = "https://tartarus.cv/api/heartbeat"

    /** The subscription group the panel-fetched premium servers live in. */
    const val PANEL_GROUP_ID = "tartarus-panel"

    /** Result of a successful refresh. */
    data class PanelSyncResult(
        /** How many premium servers were imported from the panel. */
        val premiumImported: Int,
        /** How many free VPN Gate servers the panel returned. */
        val freeCount: Int,
    )

    /** A free VPN Gate server, as the FreeGate tab shows it. */
    data class FreeServer(
        val id: String,
        /** The server host/IP (lite entries carry it; older cached
         * entries may not — [freeServerRemote] falls back to the .ovpn). */
        val host: String? = null,
        val name: String,
        val country: String,
        val countryCode: String,
        val ping: Int?,
        val score: Int?,
        val proto: String?,
        /**
         * The server's .ovpn config, base64 (the panel's `ovpn_base64`).
         * Lite entries do not carry it; the OpenVPN engine fetches it on
         * demand ([fetchOvpnBase64]) when this is null.
         */
        val ovpnBase64: String? = null,
        /** VPN Gate's public-vpn university relay is kept as a backup tier. */
        val isPublicRelay: Boolean = false,
        /** Advertised speed from the VPN Gate feed, bytes per second. */
        val speed: Long? = null,
        /** Advertised simultaneous VPN sessions. */
        val sessions: Int? = null,
        /** "panel" or "vpngate"; defaults to panel for old cached JSON. */
        val source: String = "panel",
    )

    /**
     * App remote-config, as the admin panel serves it in /api/config-lite
     * `app_config`: links Matin sets in the panel (Telegram channel,
     * support URL) that the app picks up on its next refresh — no app
     * update needed to change them. Empty until he sets them. Field
     * names are snake_case to match the panel JSON (plain Gson, no
     * naming policy), like `warp_enabled` above.
     */
    data class TartarusAppConfig(
        val telegram_channel: String = "",
        val support_url: String = "",
        /** Banner text shown under the header; empty hides it. */
        val announcement: String = "",
        /** Where the update banner sends the user; empty hides it. */
        val update_url: String = "",
        /** Newest released version; the update banner shows when this
         * is newer than the running app. Empty hides it. */
        val latest_version: String = "",
        /**
         * Tab visibility. Nullable on purpose: Gson bypasses Kotlin
         * defaults for fields missing in an old cached JSON, so a
         * non-null Boolean would deserialize as false and hide the tab
         * for everyone upgrading. Null means "not set" = visible.
         */
        val show_freegate: Boolean? = null,
        val show_masque: Boolean? = null,
    ) {
        /** FreeGate tab visible unless the panel explicitly hid it. */
        val showFreeGate: Boolean get() = show_freegate != false

        /** Masque tab visible unless the panel explicitly hid it. */
        val showMasque: Boolean get() = show_masque != false
    }

    /**
     * The panel's verdict on the stored license code, as served in the
     * config's `license` block. [expiresAt] is epoch millis, null for a
     * code without expiry (or no code at all).
     */
    data class LicenseStatus(
        val valid: Boolean = false,
        val label: String? = null,
        val expiresAt: Long? = null,
    )

    /**
     * Live panel status the home reads: license verdict, online-users
     * count, and the app remote-config. Seeded from cache so the first
     * frame already shows the right tabs/banner; [refreshFromPanel]
     * and [sendHeartbeat] update it.
     */
    data class PanelStatus(
        val license: LicenseStatus = LicenseStatus(),
        val onlineUsers: Int = 0,
        val appConfig: TartarusAppConfig = TartarusAppConfig(),
    )

    private val _status = MutableStateFlow(
        PanelStatus(
            license = cachedLicenseStatus(),
            appConfig = cachedAppConfig(),
        )
    )
    val status: StateFlow<PanelStatus> = _status.asStateFlow()

    /** The /api/config-lite shape — only the fields the app needs. */
    private class PanelConfig {
        var version: Int = 0
        var warp_enabled: Boolean = false
        var license: LicenseStatus? = null
        var online_users: Int = 0
        var free: List<JsonObject>? = null
        var premium: List<JsonObject>? = null
        var app_config: TartarusAppConfig? = null
    }

    /**
     * Makes sure the two groups the Tartarus home uses exist, creating them
     * when they are missing. Idempotent; existing groups are left alone.
     *
     * - [PANEL_GROUP_ID]: the panel-fetched premium servers (Servers tab).
     * - [AppConfig.DEFAULT_SUBSCRIPTION_ID]: the manually-added servers
     *   (Custom Configs tab). This is the default group, so servers Matin
     *   already added by hand (e.g. his Sweden config) stay exactly where
     *   they are and show up in the Custom Configs tab.
     */
    fun ensureTartarusGroups() {
        if (MmkvManager.decodeSubscription(PANEL_GROUP_ID) == null) {
            MmkvManager.tryEncodeSubscription(
                PANEL_GROUP_ID,
                SubscriptionItem().apply { remarks = "Tartarus Portal" },
            )
        }
        if (MmkvManager.decodeSubscription(AppConfig.DEFAULT_SUBSCRIPTION_ID) == null) {
            MmkvManager.tryEncodeSubscription(
                AppConfig.DEFAULT_SUBSCRIPTION_ID,
                SubscriptionItem().apply { remarks = "Custom Configs" },
            )
        }
    }

    /** The stored license code, trimmed, or null when none is stored. */
    fun storedLicenseCode(): String? =
        MmkvManager.decodeTartarusLicenseCode()?.trim()?.takeIf { it.isNotEmpty() }

    /** Stores (or, with a blank code, clears) the license code. */
    fun storeLicenseCode(code: String) {
        val trimmed = code.trim()
        if (trimmed.isEmpty()) {
            MmkvManager.clearTartarusLicenseCode()
        } else {
            MmkvManager.encodeTartarusLicenseCode(trimmed)
        }
    }

    /** The lite config URL, with the stored license code when one exists.
     * Internal for unit tests. */
    internal fun panelConfigUrl(licenseCode: String?): String {
        val code = licenseCode?.trim()?.takeIf { it.isNotEmpty() } ?: return PANEL_CONFIG_URL
        return "$PANEL_CONFIG_URL?license=${encode(code)}"
    }

    /**
     * Fetches /api/config-lite (with the stored license code) and applies
     * it. Returns the result on a successful fetch, or null when the fetch
     * failed or the panel answered with something unusable — the caller
     * then keeps the cached list and shows a short "could not refresh"
     * state. Never throws, never wipes the stored servers on failure.
     */
    fun refreshFromPanel(): PanelSyncResult? {
        return try {
            val body = HttpUtil.getUrlContent(
                UrlContentRequest(url = panelConfigUrl(storedLicenseCode()), timeout = 15000),
            )
            if (body.isNullOrBlank()) {
                return refreshVpnGateOnly()
            }
            val config = JsonUtil.fromJsonSafe(body, PanelConfig::class.java)
                ?: return refreshVpnGateOnly()

            ensureTartarusGroups()

            val uriLines = config.premium.orEmpty()
                .mapNotNull { entry -> premiumEntryToUriLine(entry) }
            val imported = if (uriLines.isNotEmpty()) {
                AngConfigManager.importBatchConfig(
                    uriLines.joinToString("\n"),
                    PANEL_GROUP_ID,
                    append = false,
                ).first
            } else {
                MmkvManager.decodeServerList(PANEL_GROUP_ID).size
            }
            applyPremiumOptions(config.premium.orEmpty())

            // Keep the panel's curated FreeGate entries, but augment them
            // with the live public volunteer pool from VPN Gate. When the
            // public API is unavailable, retain the last good public pool.
            val panelFree = parseFreeServers(JsonUtil.toJson(config.free.orEmpty()))
            val livePublic = fetchVpnGateServers()
            val oldPublic = cachedFreeServers().filter { it.source == "vpngate" }
            val mergedFree = mergeFreeServers(panelFree, livePublic ?: oldPublic)
            if (mergedFree.isNotEmpty()) {
                MmkvManager.encodeTartarusFreeServers(JsonUtil.toJson(mergedFree))
            }

            config.app_config?.let {
                MmkvManager.encodeTartarusAppConfig(JsonUtil.toJson(it))
            }

            val license = config.license ?: LicenseStatus()
            MmkvManager.encodeTartarusLicenseStatus(JsonUtil.toJson(license))
            _status.value = PanelStatus(
                license = license,
                onlineUsers = config.online_users,
                appConfig = config.app_config?.let { normalizeAppConfig(it) }
                    ?: _status.value.appConfig,
            )

            PanelSyncResult(premiumImported = imported, freeCount = mergedFree.size)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "TartarusPanelSync: panel refresh failed", e)
            // VPN Gate is an independent public source. A panel outage must
            // not hide a successful live public-feed refresh.
            refreshVpnGateOnly()
        }
    }

    /**
     * Refresh the public volunteer feed without requiring the Tartarus
     * admin panel. Used as a fallback when the panel is unavailable and
     * exposed for a manual refresh action in future UI revisions.
     *
     * Empty/malformed/failed responses never replace the last good cache.
     */
    fun refreshVpnGateServers(countries: Set<String> = VPNGATE_DEFAULT_COUNTRIES): Int? {
        val live = try {
            fetchVpnGateServers(countries)
        } catch (e: Exception) {
            LogUtil.w("TartarusPanelSync", "VPN Gate refresh failed: ${e.message}")
            null
        } ?: return null
        if (live.isEmpty()) return null
        val cachedPanel = cachedFreeServers().filter { it.source != "vpngate" }
        val merged = mergeFreeServers(cachedPanel, live)
        if (merged.isEmpty()) return null
        MmkvManager.encodeTartarusFreeServers(JsonUtil.toJson(merged))
        return merged.size
    }

    private fun refreshVpnGateOnly(): PanelSyncResult? {
        val count = refreshVpnGateServers() ?: return null
        return PanelSyncResult(
            premiumImported = MmkvManager.decodeServerList(PANEL_GROUP_ID).size,
            freeCount = count,
        )
    }

    /** Fetch the official VPN Gate CSV over HTTPS. Null means "keep cache". */
    private fun fetchVpnGateServers(
        countries: Set<String> = VPNGATE_DEFAULT_COUNTRIES,
    ): List<FreeServer>? {
        return try {
            val request = Request.Builder()
                .url(VPNGATE_API_URL)
                .header("User-Agent", "Tartarus-Portal/VPNGate")
                .header("Accept", "text/csv,text/plain;q=0.9,*/*;q=0.1")
                .get()
                .build()
            val client = OkHttpClient.Builder()
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(20, TimeUnit.SECONDS)
                .callTimeout(25, TimeUnit.SECONDS)
                .build()
            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return null
                val raw = response.body?.string() ?: return null
                if (raw.length > VPNGATE_MAX_RESPONSE_CHARS) return null
                val parsed = parseVpnGateCsv(raw, countries)
                parsed.takeIf { it.isNotEmpty() }
            }
        } catch (e: Exception) {
            LogUtil.w("TartarusPanelSync", "VPN Gate CSV fetch failed: ${e.javaClass.simpleName}")
            null
        }
    }

    /**
     * Parse VPN Gate's documented /api/iphone CSV. This is the mobile
     * counterpart of vpngate-auto-sub's fetch -> country filter -> score
     * rank -> dedupe pipeline. The default pool is JP+KR; callers may
     * request extra countries. public-vpn university relays are retained
     * but marked as backup so ordinary volunteer hosts rank ahead.
     *
     * Untrusted rows are bounded and validated: require a public IPv4
     * address, a two-letter country code, a plausible host name, and a
     * decodable OpenVPN profile with a remote endpoint. No shell/config
     * directives are executed during import.
     */
    internal fun parseVpnGateCsv(
        raw: String,
        countries: Set<String> = VPNGATE_DEFAULT_COUNTRIES,
    ): List<FreeServer> {
        val headerStart = raw.indexOf("#HostName,")
        if (headerStart < 0) return emptyList()
        val rows = parseCsvRecords(raw.substring(headerStart + 1))
        if (rows.size < 2) return emptyList()
        val headers = rows.first().map { it.trim() }
        val index = headers.withIndex().associate { it.value to it.index }
        fun field(row: List<String>, name: String): String =
            index[name]?.let { row.getOrNull(it)?.trim().orEmpty() }.orEmpty()

        val allowed = countries.map { it.trim().uppercase(Locale.US) }
            .filter { it.matches(Regex("[A-Z]{2}")) }.toSet()
        if (allowed.isEmpty()) return emptyList()

        val byIp = LinkedHashMap<String, FreeServer>()
        for (row in rows.drop(1)) {
            val ip = field(row, "IP")
            if (!isPublicIpv4(ip)) continue
            val code = field(row, "CountryShort").uppercase(Locale.US)
            if (code !in allowed) continue
            val hostName = field(row, "HostName")
            if (!hostName.matches(Regex("[A-Za-z0-9._-]{1,253}"))) continue
            val country = field(row, "CountryLong").takeIf { it.isNotBlank() } ?: code
            val encoded = field(row, "OpenVPN_ConfigData_Base64")
                .replace("\\s".toRegex(), "")
            if (encoded.isBlank() || encoded.length > 2_000_000) continue
            val profile = try {
                String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8)
            } catch (_: IllegalArgumentException) {
                continue
            }
            val remote = Regex("^remote\\s+([^\\s]+)\\s+(\\d+)", RegexOption.MULTILINE)
                .find(profile) ?: continue
            val remoteHost = remote.groupValues[1]
            val remotePort = remote.groupValues[2].toIntOrNull() ?: continue
            if (!isSafeVpnHost(remoteHost) || remotePort !in 1..65535) continue
            // The profile endpoint must match the feed row's advertised IP
            // or hostname. Do not let a valid row smuggle an unrelated LAN,
            // loopback or arbitrary third-party endpoint into the VPN client.
            if (!remoteHost.equals(ip, ignoreCase = true) &&
                !remoteHost.equals(hostName, ignoreCase = true)
            ) continue
            if (remoteHost.contains('.') && remoteHost.all { it.isDigit() || it == '.' } &&
                !isPublicIpv4(remoteHost)
            ) continue
            if (!profile.contains("<ca>", ignoreCase = true) ||
                !profile.contains("client", ignoreCase = true)
            ) continue

            val score = field(row, "Score").toIntOrNull()
            val ping = field(row, "Ping").toIntOrNull()?.takeIf { it >= 0 }
            val speed = field(row, "Speed").toLongOrNull()?.takeIf { it >= 0 }
            val sessions = field(row, "NumVpnSessions").toIntOrNull()?.takeIf { it >= 0 }
            val proto = Regex("^proto\\s+(\\w+)", RegexOption.MULTILINE)
                .find(profile)?.groupValues?.get(1)?.lowercase(Locale.US) ?: "tcp"
            val publicRelay = hostName.startsWith("public-vpn", ignoreCase = true)
            val item = FreeServer(
                id = "vpngate-${stableId(ip)}",
                host = ip,
                name = hostName,
                country = country,
                countryCode = code,
                ping = ping,
                score = score,
                proto = proto,
                ovpnBase64 = encoded,
                isPublicRelay = publicRelay,
                speed = speed,
                sessions = sessions,
                source = "vpngate",
            )
            val previous = byIp[ip]
            if (previous == null || (item.score ?: Int.MIN_VALUE) > (previous.score ?: Int.MIN_VALUE)) {
                byIp[ip] = item
            }
        }
        // Match vpngate-auto-sub: prefer volunteer residential hosts; the
        // shared public-vpn relay tier remains visible as a fallback.
        return byIp.values.sortedWith(
            compareBy<FreeServer> { it.isPublicRelay }
                .thenByDescending { it.score ?: Int.MIN_VALUE }
                .thenByDescending { it.speed ?: Long.MIN_VALUE }
                .thenBy { it.ping ?: Int.MAX_VALUE }
                .thenBy { it.name },
        )
    }

    /** RFC-4180 CSV reader (quoted commas, escaped quotes and CRLF). */
    internal fun parseCsvRecords(csv: String): List<List<String>> {
        val records = mutableListOf<List<String>>()
        var row = mutableListOf<String>()
        val cell = StringBuilder()
        var quoted = false
        var i = 0
        while (i < csv.length) {
            val ch = csv[i]
            when {
                ch == '"' && quoted && i + 1 < csv.length && csv[i + 1] == '"' -> {
                    cell.append('"')
                    i++
                }
                ch == '"' -> quoted = !quoted
                ch == ',' && !quoted -> {
                    row.add(cell.toString())
                    cell.setLength(0)
                }
                (ch == '\n' || ch == '\r') && !quoted -> {
                    if (ch == '\r' && i + 1 < csv.length && csv[i + 1] == '\n') i++
                    row.add(cell.toString())
                    cell.setLength(0)
                    if (row.any { it.isNotEmpty() }) records.add(row)
                    row = mutableListOf()
                    if (records.size >= 10000) return records
                }
                else -> cell.append(ch)
            }
            i++
        }
        if (cell.isNotEmpty() || row.isNotEmpty()) {
            row.add(cell.toString())
            if (row.any { it.isNotEmpty() }) records.add(row)
        }
        return records
    }

    private fun isPublicIpv4(value: String): Boolean {
        val octets = value.split('.')
        if (octets.size != 4) return false
        val nums = octets.map { it.toIntOrNull() ?: return false }
        if (nums.any { it !in 0..255 }) return false
        if (nums[0] == 0 || nums[0] == 10 || nums[0] == 127 || nums[0] >= 224) return false
        if (nums[0] == 169 && nums[1] == 254) return false
        if (nums[0] == 172 && nums[1] in 16..31) return false
        if (nums[0] == 192 && nums[1] == 168) return false
        if (nums[0] == 100 && nums[1] in 64..127) return false
        // Documentation, benchmarking, protocol-assignment and other
        // special-purpose blocks are not public VPN exits.
        if (nums[0] == 192 && nums[1] == 0 && nums[2] == 0) return false
        if (nums[0] == 192 && nums[1] == 0 && nums[2] == 2) return false
        if (nums[0] == 192 && nums[1] == 88 && nums[2] == 99) return false
        if (nums[0] == 198 && nums[1] in 18..19) return false
        if (nums[0] == 198 && nums[1] == 51 && nums[2] == 100) return false
        if (nums[0] == 203 && nums[1] == 0 && nums[2] == 113) return false
        return true
    }

    private fun isSafeVpnHost(value: String): Boolean =
        value.length <= 253 && value.matches(Regex("[A-Za-z0-9.-]+")) &&
            !value.startsWith(".") && !value.endsWith(".") && !value.contains("..")

    private fun stableId(value: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(value.toByteArray(StandardCharsets.UTF_8))
        return digest.take(8).joinToString("") { "%02x".format(it) }
    }

    /**
     * Merge curated panel servers and live VPN Gate records. Prefer a live
     * record when the same host is present in both sources, but preserve a
     * cached .ovpn config when the live metadata row has no config.
     */
    internal fun mergeFreeServers(
        panelServers: List<FreeServer>,
        publicServers: List<FreeServer>,
    ): List<FreeServer> {
        val merged = LinkedHashMap<String, FreeServer>()
        for (server in panelServers + publicServers) {
            val key = (server.host?.takeIf { it.isNotBlank() } ?: server.id).lowercase(Locale.US)
            val previous = merged[key]
            if (previous == null) {
                merged[key] = server
            } else {
                val preferred = if (server.source == "vpngate") server else previous
                merged[key] = preferred.copy(
                    host = preferred.host ?: previous.host ?: server.host,
                    ovpnBase64 = server.ovpnBase64 ?: previous.ovpnBase64,
                    source = if (preferred.source == "vpngate" || previous.source == "vpngate") "vpngate" else "panel",
                )
            }
        }
        return merged.values.toList()
    }

    /** Cached free servers on device (panel + public VPN Gate sources). */
    fun cachedFreeServers(): List<FreeServer> {
        val json = MmkvManager.decodeTartarusFreeServers() ?: return emptyList()
        return parseFreeServers(json)
    }

    /**
     * The app remote-config cached on device (from the last successful
     * fetch): the panel's links, e.g. the Telegram channel. Empty values
     * until Matin sets them in the admin panel. Settings and About read
     * this at tap time, so a panel change applies on the next refresh
     * with no app update.
     */
    fun cachedAppConfig(): TartarusAppConfig {
        val json = MmkvManager.decodeTartarusAppConfig() ?: return TartarusAppConfig()
        return parseAppConfig(json)
    }

    /**
     * Parses a cached `app_config` JSON object into [TartarusAppConfig].
     * Pure, so unit tests can cover it without storage. Missing or
     * malformed input yields the empty default. Internal for unit tests.
     */
    internal fun parseAppConfig(json: String): TartarusAppConfig {
        val parsed = JsonUtil.fromJsonSafe(json, TartarusAppConfig::class.java)
            ?: return TartarusAppConfig()
        return normalizeAppConfig(parsed)
    }

    /**
     * Gson bypasses Kotlin defaults for fields missing in an old cached
     * JSON and writes null into non-null String fields; normalize those
     * back to "" so callers can use the values safely. Internal for
     * unit tests.
     */
    internal fun normalizeAppConfig(config: TartarusAppConfig): TartarusAppConfig {
        return config.copy(
            telegram_channel = config.telegram_channel ?: "",
            support_url = config.support_url ?: "",
            announcement = config.announcement ?: "",
            update_url = config.update_url ?: "",
            latest_version = config.latest_version ?: "",
        )
    }

    /** The license status cached from the last successful fetch. */
    fun cachedLicenseStatus(): LicenseStatus {
        val json = MmkvManager.decodeTartarusLicenseStatus() ?: return LicenseStatus()
        return parseLicenseStatus(json)
    }

    /** Parses a `license` block JSON. Pure; internal for unit tests. */
    internal fun parseLicenseStatus(json: String): LicenseStatus {
        return JsonUtil.fromJsonSafe(json, LicenseStatus::class.java)
            ?: LicenseStatus()
    }

    /**
     * One premium entry's panel options: the raw FinalMask JSON and the
     * ECH config list Matin set in the panel. Null means "not set" —
     * applying clears the profile field, so removing an option in the
     * panel removes it in the app on the next refresh.
     */
    data class PremiumOptions(
        val finalMask: String? = null,
        val ech: String? = null,
    )

    /** Extracts [PremiumOptions] from a premium entry. Pure; internal
     * for unit tests. Blank strings count as not set. */
    internal fun premiumOptions(entry: JsonObject): PremiumOptions {
        val options = entry.getObj("options") ?: return PremiumOptions()
        return PremiumOptions(
            finalMask = options.getString("finalMask")?.trim()?.takeIf { it.isNotEmpty() },
            ech = options.getString("ech")?.trim()?.takeIf { it.isNotEmpty() },
        )
    }

    /**
     * Applies each premium entry's [PremiumOptions] to its imported
     * profile. Profiles are matched by remarks == entry name (the panel
     * writes the name into the URI fragment, so the imported profile
     * carries it): importBatchConfig dedupes and processes lines in
     * reverse, skipping unparseable ones, so list position cannot be
     * trusted as identity. Edge: two panel servers with the same name
     * share the first matching profile and the second keeps no options
     * — names are Matin's own labels, kept unique in the panel.
     */
    private fun applyPremiumOptions(entries: List<JsonObject>) {
        if (entries.isEmpty()) return
        val guidsByRemarks = MmkvManager.decodeServerList(PANEL_GROUP_ID)
            .mapNotNull { guid ->
                MmkvManager.decodeServerConfig(guid)?.let { profile -> profile.remarks to guid }
            }
            .toMap()
        for (entry in entries) {
            val name = entry.getString("name") ?: continue
            val guid = guidsByRemarks[name] ?: continue
            val profile = MmkvManager.decodeServerConfig(guid) ?: continue
            val options = premiumOptions(entry)
            if (profile.finalMask != options.finalMask ||
                profile.echConfigList != options.ech
            ) {
                profile.finalMask = options.finalMask
                profile.echConfigList = options.ech
                MmkvManager.encodeServerConfig(guid, profile)
            }
        }
    }

    /**
     * True when [latest] is a newer dotted-numeric version than
     * [current] (e.g. "1.0.13" > "1.0.12"). Non-numeric or blank input
     * is never newer, so a malformed panel value shows no banner.
     * Pure; internal for unit tests.
     */
    internal fun isNewerVersion(latest: String, current: String): Boolean {
        fun parts(version: String): List<Int>? {
            val trimmed = version.trim().removePrefix("v")
            if (trimmed.isEmpty()) return null
            return trimmed.split(".").map { it.toIntOrNull() ?: return null }
        }
        val latestParts = parts(latest) ?: return false
        val currentParts = parts(current) ?: return false
        for (i in 0 until maxOf(latestParts.size, currentParts.size)) {
            val l = latestParts.getOrElse(i) { 0 }
            val c = currentParts.getOrElse(i) { 0 }
            if (l != c) return l > c
        }
        return false
    }

    /** The anonymous heartbeat device id, generated once and stored. */
    fun deviceId(): String {
        MmkvManager.decodeTartarusDeviceId()?.takeIf { it.isNotBlank() }?.let { return it }
        val id = UUID.randomUUID().toString()
        MmkvManager.encodeTartarusDeviceId(id)
        return id
    }

    /** Heartbeat request body JSON. Pure; internal for unit tests. The
     * license code itself is never logged anywhere — only sent here. */
    internal fun heartbeatBody(device: String, version: String, license: String?): String {
        return JsonObject().apply {
            addProperty("device", device)
            addProperty("version", version)
            addProperty("license", license ?: "")
        }.toString()
    }

    /** Parses a heartbeat response's online count. Pure; internal for
     * unit tests. Null when the body carries no usable count. */
    internal fun parseOnlineUsers(json: String): Int? {
        val obj = JsonUtil.fromJsonSafe(json, JsonObject::class.java) ?: return null
        return obj.getInt("online_users")
    }

    /**
     * Sends one presence heartbeat and folds the returned online count
     * into [status]. Blocking network — call off the main thread.
     * Never throws; a failed heartbeat leaves the last count in place.
     */
    fun sendHeartbeat(version: String) {
        try {
            val body = heartbeatBody(deviceId(), version, storedLicenseCode())
            val request = Request.Builder()
                .url(PANEL_HEARTBEAT_URL)
                .post(body.toRequestBody("application/json".toMediaType()))
                .build()
            val client = OkHttpClient.Builder()
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(10, TimeUnit.SECONDS)
                .build()
            client.newCall(request).execute().use { response ->
                val text = response.body?.string() ?: return
                parseOnlineUsers(text)?.let { online ->
                    _status.value = _status.value.copy(onlineUsers = online)
                }
            }
        } catch (e: Exception) {
            LogUtil.d("TartarusPanelSync", "heartbeat failed: ${e.message}")
        }
    }

    /**
     * Fetches one free server's .ovpn (base64) on demand — lite entries
     * do not carry it. Blocking network — call off the main thread.
     * Null on any failure. Internal parse helper below for unit tests.
     */
    fun fetchOvpnBase64(serverId: String): String? {
        return try {
            val body = HttpUtil.getUrlContent(
                UrlContentRequest(
                    url = "$PANEL_OVPN_URL?id=${encode(serverId)}",
                    timeout = 15000,
                ),
            ) ?: return null
            parseOvpnResponse(body)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "TartarusPanelSync: .ovpn fetch failed for $serverId", e)
            null
        }
    }

    /** Extracts `ovpn_base64` from an /api/vpngate/ovpn response. Pure;
     * internal for unit tests. */
    internal fun parseOvpnResponse(json: String): String? {
        val obj = JsonUtil.fromJsonSafe(json, JsonObject::class.java) ?: return null
        return obj.getString("ovpn_base64")?.takeIf { it.isNotBlank() }
    }

    /**
     * Parses a cached /api/config-lite `free` list (a JSON array) into
     * [FreeServer]s. Pure, so unit tests can cover it without storage.
     * Entries without an `id` are skipped; `host` is the connect target
     * and `ovpn_base64` (only in older cached lists) is kept verbatim
     * for the OpenVPN engine. Internal for unit tests.
     */
    internal fun parseFreeServers(json: String): List<FreeServer> {
        val array = JsonUtil.fromJsonSafe(json, JsonArray::class.java) ?: return emptyList()
        return array.mapNotNull { element ->
            if (!element.isJsonObject) return@mapNotNull null
            val obj = element.asJsonObject
            val id = obj.getString("id") ?: return@mapNotNull null
            FreeServer(
                id = id,
                host = obj.getString("host")?.takeIf { it.isNotBlank() },
                name = obj.getString("name") ?: id,
                country = obj.getString("country") ?: "",
                countryCode = obj.getString("country_code") ?: "",
                ping = obj.getInt("ping"),
                score = obj.getInt("score"),
                proto = obj.getString("ovpn_proto"),
                ovpnBase64 = obj.getString("ovpn_base64"),
                isPublicRelay = obj.getBool("is_public_relay") ?: false,
                speed = obj.getLong("speed"),
                sessions = obj.getInt("sessions"),
                source = obj.getString("source") ?: "panel",
            )
        }
    }

    /**
     * One premium panel entry as a proxy URI line for the batch import.
     * Prefers the entry's verbatim `uri` (the exact link Matin pasted) —
     * that is the normal path and loses nothing. Only when an entry has no
     * `uri` (added as raw sing-box JSON) does it fall back to the legacy
     * [premiumEntryToUri] conversion. Internal for unit tests.
     */
    internal fun premiumEntryToUriLine(entry: JsonObject): String? {
        entry.getString("uri")?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        return premiumEntryToUri(entry)
    }

    /**
     * LEGACY fallback only: one premium panel entry (a sing-box outbound)
     * as a proxy URI the existing parsers understand, or null when the entry
     * has no usable server or its type has no URI form (e.g. WireGuard,
     * which needs a dedicated builder and is not a proxy URI). Used only
     * for entries without a `uri` field (added as raw sing-box JSON). The
     * round trip is lossy — fields the outbound does not carry (or carries
     * under another shape, e.g. an http transport host list, the TLS
     * insecure flag) do not survive it — so never use it when `uri` exists.
     * Internal for unit tests.
     */
    internal fun premiumEntryToUri(entry: JsonObject): String? {
        val outbound = entry.getObj("outbound") ?: return null
        val type = (entry.getString("type") ?: outbound.getString("type"))?.lowercase() ?: return null
        val server = outbound.getString("server") ?: return null
        val port = outbound.getInt("server_port") ?: return null
        val name = entry.getString("name") ?: server
        return when (type) {
            "vless" -> vlessUri(outbound, server, port, name)
            "trojan" -> trojanUri(outbound, server, port, name)
            "vmess" -> vmessUri(outbound, server, port, name)
            "shadowsocks" -> shadowsocksUri(outbound, server, port, name)
            "socks" -> socksUri(outbound, server, port, name)
            "http" -> httpUri(outbound, server, port, name)
            "hysteria2" -> hysteria2Uri(outbound, server, port, name)
            else -> null
        }
    }

    // ---- per-type URI builders (sing-box outbound -> proxy URI) ----

    private fun vlessUri(outbound: JsonObject, server: String, port: Int, name: String): String? {
        val uuid = outbound.getString("uuid") ?: return null
        val query = LinkedHashMap<String, String>()
        query["encryption"] = outbound.getString("encryption") ?: "none"
        addTlsParams(outbound, query)
        addTransportParams(outbound, query)
        outbound.getString("flow")?.let { query["flow"] = it }
        return "vless://${encodeUserInfo(uuid)}@$server:$port?${queryString(query)}#${encode(name)}"
    }

    private fun trojanUri(outbound: JsonObject, server: String, port: Int, name: String): String? {
        val password = outbound.getString("password") ?: return null
        val query = LinkedHashMap<String, String>()
        addTlsParams(outbound, query)
        addTransportParams(outbound, query)
        return "trojan://${encodeUserInfo(password)}@$server:$port?${queryString(query)}#${encode(name)}"
    }

    private fun vmessUri(outbound: JsonObject, server: String, port: Int, name: String): String? {
        val uuid = outbound.getString("uuid") ?: return null
        val vmess = JsonObject().apply {
            addProperty("v", "2")
            addProperty("ps", name)
            addProperty("add", server)
            addProperty("port", port)
            addProperty("id", uuid)
            addProperty("aid", outbound.getInt("alter_id") ?: 0)
            addProperty("scy", outbound.getString("security") ?: "auto")
            val transport = outbound.getObj("transport")
            addProperty("net", transport?.getString("type") ?: "tcp")
            addProperty("type", "none")
            addProperty("host", transportHost(transport) ?: "")
            addProperty("path", transport?.getString("path") ?: "")
            val tls = outbound.getObj("tls")
            val reality = tls?.getObj("reality")
            addProperty("tls", if (reality != null || tls?.getBool("enabled") == true) "tls" else "")
            addProperty("sni", tls?.getString("server_name") ?: "")
            addProperty("fp", tls?.getObj("utls")?.getString("fingerprint") ?: "")
            addProperty("alpn", tls?.getStringArray("alpn")?.joinToString(",") ?: "")
        }
        val base64 = Base64.getEncoder().encodeToString(JsonUtil.toJson(vmess).toByteArray(StandardCharsets.UTF_8))
        return "vmess://$base64"
    }

    private fun shadowsocksUri(outbound: JsonObject, server: String, port: Int, name: String): String? {
        val method = outbound.getString("method") ?: return null
        val password = outbound.getString("password") ?: return null
        val userInfo = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("$method:$password".toByteArray(StandardCharsets.UTF_8))
        return "ss://$userInfo@$server:$port#${encode(name)}"
    }

    private fun socksUri(outbound: JsonObject, server: String, port: Int, name: String): String? {
        val user = outbound.getString("username")
        val pass = outbound.getString("password")
        val userInfo = if (user != null) {
            encodeUserInfo(user) + if (pass != null) ":${encodeUserInfo(pass)}" else ""
        } else {
            ""
        }
        val prefix = if (userInfo.isNotEmpty()) "$userInfo@" else ""
        return "socks://$prefix$server:$port#${encode(name)}"
    }

    private fun httpUri(outbound: JsonObject, server: String, port: Int, name: String): String? {
        val user = outbound.getString("username")
        val pass = outbound.getString("password")
        val userInfo = if (user != null) {
            encodeUserInfo(user) + if (pass != null) ":${encodeUserInfo(pass)}" else ""
        } else {
            ""
        }
        val prefix = if (userInfo.isNotEmpty()) "$userInfo@" else ""
        return "http://$prefix$server:$port#${encode(name)}"
    }

    private fun hysteria2Uri(outbound: JsonObject, server: String, port: Int, name: String): String? {
        val password = outbound.getString("password") ?: return null
        val query = LinkedHashMap<String, String>()
        query["security"] = "tls"
        val tls = outbound.getObj("tls")
        tls?.getString("server_name")?.let { query["sni"] = it }
        tls?.getStringArray("alpn")?.joinToString(",")?.let { query["alpn"] = it }
        return "hysteria2://${encodeUserInfo(password)}@$server:$port?${queryString(query)}#${encode(name)}"
    }

    // ---- shared TLS / transport mapping ----

    /**
     * TLS + Reality of a sing-box outbound as the query params the existing
     * parsers read (security/sni/fp/alpn/pbk/sid/spx).
     */
    private fun addTlsParams(outbound: JsonObject, query: MutableMap<String, String>) {
        val tls = outbound.getObj("tls")
        val reality = tls?.getObj("reality")
        if (reality != null) {
            query["security"] = "reality"
            reality.getString("public_key")?.let { query["pbk"] = it }
            reality.getString("short_id")?.let { query["sid"] = it }
            reality.getString("spider_x")?.let { query["spx"] = it }
        } else if (tls?.getBool("enabled") == true) {
            query["security"] = "tls"
        } else {
            query["security"] = "none"
        }
        tls?.getString("server_name")?.let { query["sni"] = it }
        tls?.getObj("utls")?.getString("fingerprint")?.let { query["fp"] = it }
        tls?.getStringArray("alpn")?.joinToString(",")?.let { query["alpn"] = it }
    }

    /**
     * Transport of a sing-box outbound as the query params the existing
     * parsers read (type/host/path/serviceName).
     */
    private fun addTransportParams(outbound: JsonObject, query: MutableMap<String, String>) {
        val transport = outbound.getObj("transport") ?: return
        val type = transport.getString("type") ?: return
        query["type"] = type
        when (type.lowercase()) {
            "grpc" -> transport.getString("service_name")?.let { query["serviceName"] = it }
            else -> {
                transportHost(transport)?.let { query["host"] = it }
                transport.getString("path")?.let { query["path"] = it }
            }
        }
    }

    /** The Host header of a websocket/http transport, if it has one. */
    private fun transportHost(transport: JsonObject?): String? {
        if (transport == null) return null
        return transport.getObj("headers")?.getString("Host")
            ?: transport.getString("host")
    }

    // ---- small JSON / encoding helpers ----

    private fun JsonObject.getString(key: String): String? {
        val element = get(key) ?: return null
        if (!element.isJsonPrimitive) return null
        val primitive = element.asJsonPrimitive
        return if (primitive.isString) primitive.asString else null
    }

    private fun JsonObject.getInt(key: String): Int? {
        val element = get(key) ?: return null
        if (!element.isJsonPrimitive) return null
        val primitive = element.asJsonPrimitive
        return if (primitive.isNumber) primitive.asInt else null
    }

    private fun JsonObject.getLong(key: String): Long? {
        val element = get(key) ?: return null
        if (!element.isJsonPrimitive) return null
        val primitive = element.asJsonPrimitive
        return if (primitive.isNumber) primitive.asLong else null
    }

    private fun JsonObject.getBool(key: String): Boolean? {
        val element = get(key) ?: return null
        if (!element.isJsonPrimitive) return null
        val primitive = element.asJsonPrimitive
        return if (primitive.isBoolean) primitive.asBoolean else null
    }

    private fun JsonObject.getObj(key: String): JsonObject? {
        val element = get(key) ?: return null
        return if (element.isJsonObject) element.asJsonObject else null
    }

    private fun JsonObject.getStringArray(key: String): List<String>? {
        val element = get(key) ?: return null
        if (!element.isJsonArray) return null
        val array: JsonArray = element.asJsonArray
        return array.mapNotNull { item ->
            if (item.isJsonPrimitive && item.asJsonPrimitive.isString) item.asString else null
        }.ifEmpty { null }
    }

    private fun queryString(query: Map<String, String>): String =
        query.entries.joinToString("&") { (key, value) -> "$key=${encode(value)}" }

    /** URL-encodes a query/fragment value (spaces as %20, not +). */
    private fun encode(value: String): String =
        URLEncoder.encode(value, StandardCharsets.UTF_8.name()).replace("+", "%20")

    /** URL-encodes a userinfo value (uuid / password). */
    private fun encodeUserInfo(value: String): String = encode(value)

    // ---- device-side ping for FreeGate servers ----

    /**
     * Measures a FreeGate server's latency FROM THIS DEVICE (not from the
     * panel/worker): a TCP connect to the server's endpoint (its lite
     * `host` on 443, or an older cached entry's .ovpn `remote`). The panel's `ping` comes from VPN Gate's
     * feed, measured on their network — it says nothing about Matin's
     * latency from Iran, so the FreeGate tab shows this measurement
     * instead whenever one exists.
     *
     * A refused connect still counts: the host answered with a RST, which
     * took about one RTT. A timeout (no answer at all) returns null.
     * Runs on [Dispatchers.IO]; never throws.
     */
    suspend fun measureFreeServerPing(server: FreeServer, timeoutMs: Int = 3000): Long? {
        val (host, port) = freeServerRemote(server) ?: return null
        return try {
            withContext(Dispatchers.IO) {
                val start = System.nanoTime()
                try {
                    Socket().use { socket ->
                        socket.connect(InetSocketAddress(host, port), timeoutMs)
                    }
                } catch (e: ConnectException) {
                    // Refused: the host answered with a RST — that round
                    // trip is still a valid latency measurement.
                }
                (System.nanoTime() - start) / 1_000_000
            }
        } catch (e: Exception) {
            LogUtil.d("TartarusPanelSync", "TCP ping failed for ${server.id}: ${e.message}")
            null
        }
    }

    /**
     * A FreeGate server's endpoint (host, port): the lite entry's `host`
     * on 443 (the SoftEther/native protocol port, and what the device
     * ping measures) when present; otherwise the first `remote` line of
     * an older cached entry's .ovpn. Internal for unit tests.
     */
    internal fun freeServerRemote(server: FreeServer): Pair<String, Int>? {
        server.host?.takeIf { it.isNotBlank() }?.let { return it to 443 }
        val b64 = server.ovpnBase64 ?: return null
        val config = try {
            String(Base64.getDecoder().decode(b64.replace("\\s".toRegex(), "")), StandardCharsets.UTF_8)
        } catch (e: IllegalArgumentException) {
            return null
        }
        // The first `remote <host> <port>` line is the OpenVPN endpoint.
        val match = Regex("^remote\\s+(\\S+)\\s+(\\d+)", RegexOption.MULTILINE).find(config)
            ?: return null
        val port = match.groupValues[2].toIntOrNull() ?: return null
        return match.groupValues[1] to port
    }
}
