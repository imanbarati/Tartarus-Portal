package com.v2ray.ang.handler

/**
 * Tartarus Portal: the FreeGate tab's تفکیک سازی (categorization) of the
 * panel's free VPN Gate servers.
 *
 * Pure logic, no Android calls, so unit tests cover it directly: servers
 * are grouped by country (flag + country name + count), sorted within each
 * country by ping (fastest first, unmeasured last), and the countries
 * themselves are ordered by their fastest server. The tab also filters by
 * a search query (name / country / country code) and by region.
 *
 * A server is OpenVPN, not an Xray profile: it carries no editable
 * profile, so its row never opens an editor — tapping it only selects it
 * as the connect target for [TartarusOpenVpn].
 */
object TartarusFreeGate {

    /** Regions the FreeGate tab filters by. */
    enum class FreeGateRegion {
        EUROPE, ASIA, AMERICAS, AFRICA, OCEANIA, OTHER
    }

    /** One country's servers, as one section of the FreeGate list. */
    data class FreeGateCountryGroup(
        val country: String,
        val countryCode: String,
        val servers: List<TartarusPanelSync.FreeServer>,
    )

    // ISO 3166-1 alpha-2 codes per region. Anything not listed here is
    // [FreeGateRegion.OTHER]; the panel's ~20 servers are almost all
    // Europe / Asia / Americas, so the lists cover those well and the
    // fallback keeps an unlisted country visible instead of dropping it.
    private val EUROPE_CODES = setOf(
        "AL", "AD", "AT", "AZ", "BY", "BE", "BA", "BG", "HR", "CY", "CZ",
        "DK", "EE", "FI", "FR", "GE", "DE", "GR", "HU", "IS", "IE", "IT",
        "LV", "LI", "LT", "LU", "MT", "MD", "MC", "ME", "NL", "MK", "NO",
        "PL", "PT", "RO", "RU", "SM", "RS", "SK", "SI", "ES", "SE", "CH",
        "TR", "UA", "GB", "VA", "XK",
    )
    private val ASIA_CODES = setOf(
        "AF", "BH", "BD", "BN", "KH", "CN", "HK", "IN", "ID", "IR", "IQ",
        "IL", "JP", "JO", "KZ", "KW", "KG", "LA", "LB", "MO", "MY", "MV",
        "MN", "MM", "NP", "OM", "PK", "PS", "PH", "QA", "SA", "SG", "KR",
        "LK", "SY", "TW", "TJ", "TH", "TM", "AE", "UZ", "VN", "YE",
    )
    private val AMERICAS_CODES = setOf(
        "AG", "AR", "BS", "BB", "BZ", "BM", "BO", "BR", "KY", "CA", "CL",
        "CO", "CR", "CU", "DM", "DO", "EC", "SV", "GD", "GT", "GY", "HT",
        "HN", "JM", "MX", "NI", "PA", "PY", "PE", "PR", "KN", "LC", "VC",
        "SR", "TT", "US", "UY", "VE",
    )
    private val AFRICA_CODES = setOf(
        "DZ", "AO", "BJ", "BW", "BF", "BI", "CM", "CV", "CF", "TD", "KM",
        "CG", "CD", "DJ", "EG", "GQ", "ER", "SZ", "ET", "GA", "GM", "GH",
        "GN", "GW", "CI", "KE", "LS", "LR", "LY", "MG", "MW", "ML", "MR",
        "MU", "MA", "MZ", "NA", "NE", "NG", "RW", "ST", "SN", "SC", "SL",
        "SO", "ZA", "SS", "SD", "TZ", "TG", "TN", "UG", "ZM", "ZW",
    )
    private val OCEANIA_CODES = setOf(
        "AU", "FJ", "KI", "MH", "FM", "NR", "NZ", "PW", "PG", "WS", "SB",
        "TO", "TV", "VU",
    )

    /** The region of an ISO country code; unlisted codes are [OTHER]. */
    fun regionOfCountry(countryCode: String): FreeGateRegion {
        return when (countryCode.trim().uppercase()) {
            in EUROPE_CODES -> FreeGateRegion.EUROPE
            in ASIA_CODES -> FreeGateRegion.ASIA
            in AMERICAS_CODES -> FreeGateRegion.AMERICAS
            in AFRICA_CODES -> FreeGateRegion.AFRICA
            in OCEANIA_CODES -> FreeGateRegion.OCEANIA
            else -> FreeGateRegion.OTHER
        }
    }

    /**
     * Filters [servers] by [query] (name / country / country code,
     * case-insensitive) and [region] (null means all regions), then groups
     * them by country: servers sorted by ping (fastest first, unmeasured
     * last), countries ordered by their fastest server, then by name.
     */
    fun groupFreeServers(
        servers: List<TartarusPanelSync.FreeServer>,
        query: String,
        region: FreeGateRegion?,
    ): List<FreeGateCountryGroup> {
        val q = query.trim().lowercase()
        // The FreeGate LazyColumn uses server id as its item key, so a
        // duplicate id crashes the app on scroll (IllegalArgumentException:
        // Key ... was already used). VPN Gate can list the same host/IP
        // twice (two server entries behind one IP — live 2026-12-10:
        // 109.68.187.94 appeared twice, both RU), and the panel derives
        // the id from the hostname, so those rows share an id. The panel
        // dedupes too, but a stale cached list can still carry one — so
        // drop duplicates here as well, keeping the first (highest-score)
        // entry. This makes the tab immune to duplicate ids from any
        // source.
        val deduped = servers.distinctBy { it.id }
        val filtered = deduped.filter { server ->
            (region == null || regionOfCountry(server.countryCode) == region) &&
                (q.isEmpty() ||
                    server.name.lowercase().contains(q) ||
                    server.country.lowercase().contains(q) ||
                    server.countryCode.lowercase().contains(q))
        }
        val byCountry = filtered.groupBy { it.countryCode.trim().uppercase() }
        return byCountry.map { (code, list) ->
            FreeGateCountryGroup(
                country = list.firstOrNull()?.country?.takeIf { it.isNotBlank() } ?: code,
                countryCode = code,
                // The Auto Sub policy keeps ordinary volunteer hosts ahead of the
                // shared public-vpn relay tier; within each tier use the
                // best measured latency first.
                servers = list.sortedWith(
                    compareBy<TartarusPanelSync.FreeServer> { it.isPublicRelay }
                        .thenBy { it.ping ?: Int.MAX_VALUE }
                        .thenByDescending { it.score ?: Int.MIN_VALUE },
                ),
            )
        }.sortedWith(
            compareBy<FreeGateCountryGroup> { it.servers.firstOrNull()?.ping ?: Int.MAX_VALUE }
                .thenBy { it.country },
        )
    }

    /**
     * The flag emoji for an ISO country code (regional indicator symbols),
     * e.g. "SE" -> 🇸🇪. Returns "" for a code that is not two ASCII
     * letters, so the row falls back to the country name alone.
     */
    fun countryFlagEmoji(countryCode: String): String {
        val code = countryCode.trim().uppercase()
        if (code.length != 2 || !code.all { it in 'A'..'Z' }) return ""
        return buildString {
            code.forEach { letter ->
                append(Character.toChars(0x1F1E6 + (letter - 'A')))
            }
        }
    }
}
