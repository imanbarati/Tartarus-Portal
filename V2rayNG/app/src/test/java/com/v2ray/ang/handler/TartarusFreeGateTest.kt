package com.v2ray.ang.handler

import com.v2ray.ang.handler.TartarusFreeGate.FreeGateRegion
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Unit tests for [TartarusFreeGate]: the FreeGate tab's categorization
 * of the panel's free VPN Gate servers. All values here are synthetic
 * test data, not real servers.
 */
class TartarusFreeGateTest {

    private fun freeServer(
        id: String,
        name: String = id,
        country: String = "",
        countryCode: String = "",
        ping: Int? = null,
        score: Int? = null,
        isPublicRelay: Boolean = false,
    ) = TartarusPanelSync.FreeServer(
        id = id,
        name = name,
        country = country,
        countryCode = countryCode,
        ping = ping,
        score = score,
        proto = "UDP",
        isPublicRelay = isPublicRelay,
    )

    @Test
    fun regionOfCountryMapsKnownCodes() {
        assertEquals(FreeGateRegion.EUROPE, TartarusFreeGate.regionOfCountry("SE"))
        assertEquals(FreeGateRegion.EUROPE, TartarusFreeGate.regionOfCountry("de"))
        assertEquals(FreeGateRegion.ASIA, TartarusFreeGate.regionOfCountry("JP"))
        assertEquals(FreeGateRegion.AMERICAS, TartarusFreeGate.regionOfCountry("US"))
        assertEquals(FreeGateRegion.AFRICA, TartarusFreeGate.regionOfCountry("ZA"))
        assertEquals(FreeGateRegion.OCEANIA, TartarusFreeGate.regionOfCountry("AU"))
    }

    @Test
    fun regionOfCountryFallsBackToOther() {
        assertEquals(FreeGateRegion.OTHER, TartarusFreeGate.regionOfCountry("XX"))
        assertEquals(FreeGateRegion.OTHER, TartarusFreeGate.regionOfCountry(""))
    }

    @Test
    fun groupsByCountrySortedByFastestPing() {
        val servers = listOf(
            freeServer("jp-1", "Japan 1", "Japan", "JP", ping = 200),
            freeServer("se-1", "Sweden 1", "Sweden", "SE", ping = 150),
            freeServer("se-2", "Sweden 2", "Sweden", "SE", ping = 90),
            freeServer("jp-2", "Japan 2", "Japan", "JP", ping = 300),
        )
        val groups = TartarusFreeGate.groupFreeServers(servers, "", null)

        assertEquals(listOf("SE", "JP"), groups.map { it.countryCode })
        assertEquals("Sweden", groups[0].country)
        // Fastest first inside the country; unmeasured last.
        assertEquals(listOf("se-2", "se-1"), groups[0].servers.map { it.id })
        assertEquals(listOf("jp-1", "jp-2"), groups[1].servers.map { it.id })
    }

    @Test
    fun unmeasuredServersSortLast() {
        val servers = listOf(
            freeServer("a", "A", "Sweden", "SE", ping = null),
            freeServer("b", "B", "Sweden", "SE", ping = 50),
        )
        val groups = TartarusFreeGate.groupFreeServers(servers, "", null)

        assertEquals(listOf("b", "a"), groups.single().servers.map { it.id })
    }

    @Test
    fun searchFiltersByNameCountryAndCode() {
        val servers = listOf(
            freeServer("jp-1", "Tokyo Fast", "Japan", "JP", ping = 100),
            freeServer("se-1", "Stockholm", "Sweden", "SE", ping = 100),
        )
        assertEquals(
            listOf("jp-1"),
            TartarusFreeGate.groupFreeServers(servers, "tokyo", null)
                .flatMap { it.servers }.map { it.id },
        )
        assertEquals(
            listOf("se-1"),
            TartarusFreeGate.groupFreeServers(servers, "sweden", null)
                .flatMap { it.servers }.map { it.id },
        )
        assertEquals(
            listOf("jp-1"),
            TartarusFreeGate.groupFreeServers(servers, "jp", null)
                .flatMap { it.servers }.map { it.id },
        )
        assertTrue(
            TartarusFreeGate.groupFreeServers(servers, "zzz", null).isEmpty(),
        )
    }

    @Test
    fun regionFilterKeepsOnlyThatRegion() {
        val servers = listOf(
            freeServer("jp-1", "Japan 1", "Japan", "JP", ping = 100),
            freeServer("se-1", "Sweden 1", "Sweden", "SE", ping = 100),
            freeServer("us-1", "US 1", "United States", "US", ping = 100),
        )
        val groups = TartarusFreeGate.groupFreeServers(servers, "", FreeGateRegion.EUROPE)
        assertEquals(listOf("SE"), groups.map { it.countryCode })
    }

    @Test
    fun duplicateIdsAreDedupedKeepingFirst() {
        // Live 2026-12-10: VPN Gate listed 109.68.187.94 twice (two
        // server entries behind one IP) and the panel derives the id
        // from the hostname, so both rows shared an id. The FreeGate
        // LazyColumn uses id as its item key, so the duplicate crashed
        // the app on scroll (Key ... was already used). The tab must
        // never show the same id twice, whatever the feed sends.
        val servers = listOf(
            freeServer("vg-109-68-187-94", "vpn774748764", "Russian Federation", "RU", ping = 21),
            freeServer("vg-109-68-187-94", "vpn814872525", "Russian Federation", "RU", ping = 21),
            freeServer("jp-1", "Japan 1", "Japan", "JP", ping = 100),
        )
        val groups = TartarusFreeGate.groupFreeServers(servers, "", null)
        val ids = groups.flatMap { it.servers }.map { it.id }
        assertEquals(listOf("vg-109-68-187-94", "jp-1"), ids)
        assertEquals("vpn774748764", groups.flatMap { it.servers }.first().name)
    }


    @Test
    fun individualVolunteerNodesRankAheadOfSharedPublicVpnRelays() {
        val servers = listOf(
            freeServer(
                "relay",
                "public-vpn-jp",
                "Japan",
                "JP",
                ping = 5,
                score = 2000,
                isPublicRelay = true,
            ),
            freeServer(
                "volunteer",
                "jp-volunteer",
                "Japan",
                "JP",
                ping = 120,
                score = 900,
            ),
        )

        val groups = TartarusFreeGate.groupFreeServers(servers, "", null)

        assertEquals(
            listOf("volunteer", "relay"),
            groups.single().servers.map { it.id },
        )
    }

    @Test
    fun flagEmojiForCountryCode() {
        assertEquals("🇸🇪", TartarusFreeGate.countryFlagEmoji("SE"))
        assertEquals("🇯🇵", TartarusFreeGate.countryFlagEmoji("jp"))
        assertEquals("", TartarusFreeGate.countryFlagEmoji(""))
        assertEquals("", TartarusFreeGate.countryFlagEmoji("SWE"))
        assertEquals("", TartarusFreeGate.countryFlagEmoji("S1"))
    }
}
