package com.v2ray.ang.handler

import com.google.gson.JsonObject
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Unit tests for [TartarusPanelSync.premiumEntryToUri]: the admin panel's
 * sing-box outbound JSON becomes a proxy URI the existing parsers read.
 * All values here are synthetic test data, not real servers or credentials.
 */
class TartarusPanelSyncTest {

    private fun vlessRealityEntry(): JsonObject {
        val reality = JsonObject().apply {
            addProperty("public_key", "test-public-key")
            addProperty("short_id", "test-short-id")
            addProperty("spider_x", "/test-spider-x")
        }
        val utls = JsonObject().apply {
            addProperty("fingerprint", "chrome")
        }
        val tls = JsonObject().apply {
            addProperty("enabled", true)
            addProperty("server_name", "example.com")
            add("utls", utls)
            add("reality", reality)
        }
        val outbound = JsonObject().apply {
            addProperty("type", "vless")
            addProperty("server", "203.0.113.10")
            addProperty("server_port", 443)
            addProperty("uuid", "00000000-0000-0000-0000-000000000000")
            addProperty("flow", "xtls-rprx-vision")
            addProperty("encryption", "none")
            add("tls", tls)
        }
        return JsonObject().apply {
            addProperty("id", "test-1")
            addProperty("name", "Test Server")
            addProperty("type", "vless")
            add("outbound", outbound)
        }
    }

    @Test
    fun vlessRealityOutboundBecomesAUriWithTheRealityParams() {
        val uri = TartarusPanelSync.premiumEntryToUri(vlessRealityEntry())

        assertTrue(uri != null, "a VLESS Reality outbound must convert")
        assertTrue(uri!!.startsWith("vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?"))
        assertTrue(uri.contains("encryption=none"))
        assertTrue(uri.contains("security=reality"))
        assertTrue(uri.contains("sni=example.com"))
        assertTrue(uri.contains("fp=chrome"))
        assertTrue(uri.contains("pbk=test-public-key"))
        assertTrue(uri.contains("sid=test-short-id"))
        // The spiderX path is URL-encoded, so the parser reads it back whole.
        assertTrue(uri.contains("spx=%2Ftest-spider-x"))
        assertTrue(uri.contains("flow=xtls-rprx-vision"))
        assertTrue(uri.endsWith("#Test%20Server"))
    }

    @Test
    fun vlessTlsWebsocketOutboundKeepsTransportAndTls() {
        val headers = JsonObject().apply {
            addProperty("Host", "example.org")
        }
        val transport = JsonObject().apply {
            addProperty("type", "ws")
            addProperty("path", "/ws-path")
            add("headers", headers)
        }
        val tls = JsonObject().apply {
            addProperty("enabled", true)
            addProperty("server_name", "example.org")
        }
        val outbound = JsonObject().apply {
            addProperty("type", "vless")
            addProperty("server", "203.0.113.20")
            addProperty("server_port", 8443)
            addProperty("uuid", "11111111-1111-1111-1111-111111111111")
            addProperty("encryption", "none")
            add("tls", tls)
            add("transport", transport)
        }
        val entry = JsonObject().apply {
            addProperty("name", "WS Server")
            addProperty("type", "vless")
            add("outbound", outbound)
        }

        val uri = TartarusPanelSync.premiumEntryToUri(entry)

        assertTrue(uri != null, "a VLESS TLS websocket outbound must convert")
        assertTrue(uri!!.contains("security=tls"))
        assertTrue(uri.contains("sni=example.org"))
        assertTrue(uri.contains("type=ws"))
        assertTrue(uri.contains("host=example.org"))
        assertTrue(uri.contains("path=%2Fws-path"))
    }

    @Test
    fun entryWithoutAServerDoesNotConvert() {
        val outbound = JsonObject().apply {
            addProperty("type", "vless")
            addProperty("uuid", "00000000-0000-0000-0000-000000000000")
        }
        val entry = JsonObject().apply {
            addProperty("name", "No Server")
            addProperty("type", "vless")
            add("outbound", outbound)
        }

        assertNull(TartarusPanelSync.premiumEntryToUri(entry))
    }

    @Test
    fun unknownOutboundTypeDoesNotConvert() {
        val outbound = JsonObject().apply {
            addProperty("type", "wireguard")
            addProperty("server", "203.0.113.30")
            addProperty("server_port", 51820)
        }
        val entry = JsonObject().apply {
            addProperty("name", "WG Server")
            addProperty("type", "wireguard")
            add("outbound", outbound)
        }

        assertNull(TartarusPanelSync.premiumEntryToUri(entry))
    }

    @Test
    fun entryWithUriIsUsedVerbatim() {
        // The panel serves the exact pasted URI; the app must import it
        // as-is, never rebuild it from the outbound. The outbound here
        // deliberately disagrees with the URI (different server) so a
        // rebuild would be caught.
        val outbound = JsonObject().apply {
            addProperty("type", "vless")
            addProperty("server", "203.0.113.99")
            addProperty("server_port", 443)
            addProperty("uuid", "00000000-0000-0000-0000-000000000000")
            addProperty("encryption", "none")
        }
        val uri = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:19328" +
            "?security=reality&encryption=mlkem768x25519plus.native.0rtt.testkey" +
            "&pbk=test-public-key&sid=test-short-id&spx=%2Ftest-spider-x" +
            "&sni=test.example.com&fp=chrome&type=tcp#Test%20Sweden"
        val entry = JsonObject().apply {
            addProperty("id", "test-uri")
            addProperty("name", "Test Sweden")
            addProperty("type", "vless")
            addProperty("uri", uri)
            add("outbound", outbound)
        }

        assertEquals(uri, TartarusPanelSync.premiumEntryToUriLine(entry))
    }

    @Test
    fun entryWithoutUriFallsBackToLegacyConversion() {
        // Raw sing-box JSON entries have no URI; the legacy conversion is
        // the only path for them.
        val uri = TartarusPanelSync.premiumEntryToUriLine(vlessRealityEntry())
        assertTrue(uri != null, "a VLESS Reality outbound without uri must still convert")
        assertTrue(uri!!.startsWith("vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?"))
        assertTrue(uri.contains("security=reality"))
        assertTrue(uri.contains("spx=%2Ftest-spider-x"))
    }

    @Test
    fun entryWithBlankUriFallsBackToLegacyConversion() {
        val entry = vlessRealityEntry()
        entry.addProperty("uri", "   ")
        val uri = TartarusPanelSync.premiumEntryToUriLine(entry)
        assertTrue(uri != null, "a blank uri must fall back to the legacy conversion")
        assertTrue(uri!!.contains("security=reality"))
    }

    @Test
    fun panelGroupIdIsStable() {
        // The Servers tab and the Custom tab address the panel group by this
        // id; it must not drift.
        assertEquals("tartarus-panel", TartarusPanelSync.PANEL_GROUP_ID)
    }

    @Test
    fun parseFreeServersKeepsOvpnConfig() {
        // The FreeGate tab's OpenVPN engine needs the panel's ovpn_base64
        // verbatim; entries without an id are skipped.
        val json = """[
            {"id":"jp-1","name":"Japan 1","country":"Japan","country_code":"JP",
             "ping":120,"score":900,"ovpn_proto":"UDP","ovpn_base64":"Y2xpZW50Cg=="},
            {"name":"No id here"},
            {"id":"se-1","name":"Sweden 1","country":"Sweden","country_code":"SE"}
        ]"""
        val servers = TartarusPanelSync.parseFreeServers(json)

        assertEquals(2, servers.size)
        assertEquals("Y2xpZW50Cg==", servers[0].ovpnBase64)
        assertEquals("UDP", servers[0].proto)
        assertEquals(120, servers[0].ping)
        assertEquals(900, servers[0].score)
        assertNull(servers[1].ovpnBase64)
    }

    @Test
    fun parseFreeServersHandlesBadJson() {
        assertTrue(TartarusPanelSync.parseFreeServers("not json").isEmpty())
        assertTrue(TartarusPanelSync.parseFreeServers("[]").isEmpty())
    }

    @Test
    fun freeServerRemoteReadsFirstRemoteLine() {
        // The device ping connects to the .ovpn's `remote` endpoint.
        // Synthetic config, not a real server.
        val ovpn = java.util.Base64.getEncoder().encodeToString(
            "client\ndev tun\nproto tcp\nremote 203.0.113.10 443\nremote 198.51.100.20 443\n".toByteArray()
        )
        val server = TartarusPanelSync.FreeServer(
            id = "vg-203-0-113-10", name = "Test", country = "Testland",
            countryCode = "TL", ping = 100, score = 1, proto = "tcp",
            ovpnBase64 = ovpn,
        )
        assertEquals("203.0.113.10" to 443, TartarusPanelSync.freeServerRemote(server))
    }

    @Test
    fun freeServerRemoteReturnsNullWithoutConfig() {
        val server = TartarusPanelSync.FreeServer(
            id = "vg-none", name = "Test", country = "Testland",
            countryCode = "TL", ping = null, score = null, proto = null,
            ovpnBase64 = null,
        )
        assertNull(TartarusPanelSync.freeServerRemote(server))
        val bad = server.copy(ovpnBase64 = "not-valid-base64!!!")
        assertNull(TartarusPanelSync.freeServerRemote(bad))
    }

    @Test
    fun parseAppConfigReadsPanelLinks() {
        // The admin panel's app_config (snake_case JSON) becomes the
        // remote-config the app uses for its Telegram channel link.
        val cfg = TartarusPanelSync.parseAppConfig(
            """{"telegram_channel":"https://t.me/example","support_url":"https://t.me/support"}"""
        )
        assertEquals("https://t.me/example", cfg.telegram_channel)
        assertEquals("https://t.me/support", cfg.support_url)
    }

    @Test
    fun parseAppConfigDefaultsToEmpty() {
        val empty = TartarusPanelSync.parseAppConfig("{}")
        assertEquals("", empty.telegram_channel)
        assertEquals("", empty.support_url)
        val bad = TartarusPanelSync.parseAppConfig("not json")
        assertEquals("", bad.telegram_channel)
        assertEquals("", bad.support_url)
    }

    @Test
    fun parseFreeServersReadsLiteHost() {
        // Lite entries carry host and no ovpn_base64.
        val json = """[{"id":"vg-203-0-113-10","host":"203.0.113.10","name":"Test",
            "country":"Testland","country_code":"TL","ping":50,"score":10,
            "ovpn_proto":"tcp"}]"""
        val servers = TartarusPanelSync.parseFreeServers(json)
        assertEquals(1, servers.size)
        assertEquals("203.0.113.10", servers[0].host)
        assertNull(servers[0].ovpnBase64)
        assertEquals(
            "203.0.113.10" to 443,
            TartarusPanelSync.freeServerRemote(servers[0]),
        )
    }

    @Test
    fun parseAppConfigOldShapeKeepsTabsVisible() {
        // A cached app_config from before the tab toggles existed:
        // missing fields must not hide tabs or null the strings.
        val cfg = TartarusPanelSync.parseAppConfig(
            """{"telegram_channel":"https://t.me/example"}"""
        )
        assertTrue(cfg.showFreeGate)
        assertTrue(cfg.showMasque)
        assertEquals("", cfg.announcement)
        assertEquals("", cfg.update_url)
        assertEquals("", cfg.latest_version)
        assertEquals("", cfg.support_url)
    }

    @Test
    fun parseAppConfigReadsNewFields() {
        val cfg = TartarusPanelSync.parseAppConfig(
            """{"announcement":"hi","update_url":"https://example.com/app.apk",
               "latest_version":"1.0.14","show_freegate":false,"show_masque":true}"""
        )
        assertEquals("hi", cfg.announcement)
        assertEquals("https://example.com/app.apk", cfg.update_url)
        assertEquals("1.0.14", cfg.latest_version)
        assertFalse(cfg.showFreeGate)
        assertTrue(cfg.showMasque)
    }

    @Test
    fun premiumOptionsExtractsAndClears() {
        val withOptions = JsonObject().apply {
            add("options", JsonObject().apply {
                addProperty("finalMask", "{\"tcp\":[]}")
                addProperty("ech", "ech-list")
            })
        }
        val options = TartarusPanelSync.premiumOptions(withOptions)
        assertEquals("{\"tcp\":[]}", options.finalMask)
        assertEquals("ech-list", options.ech)

        // No options block / blank strings mean "clear the fields".
        assertNull(TartarusPanelSync.premiumOptions(JsonObject()).finalMask)
        val blank = JsonObject().apply {
            add("options", JsonObject().apply {
                addProperty("finalMask", "  ")
                addProperty("ech", "")
            })
        }
        assertNull(TartarusPanelSync.premiumOptions(blank).finalMask)
        assertNull(TartarusPanelSync.premiumOptions(blank).ech)
    }

    @Test
    fun panelConfigUrlCarriesLicenseOnlyWhenStored() {
        assertEquals(
            "https://tartarus.cv/api/config-lite",
            TartarusPanelSync.panelConfigUrl(null),
        )
        assertEquals(
            "https://tartarus.cv/api/config-lite",
            TartarusPanelSync.panelConfigUrl("  "),
        )
        assertEquals(
            "https://tartarus.cv/api/config-lite?license=TP-TEST-CODE",
            TartarusPanelSync.panelConfigUrl("TP-TEST-CODE"),
        )
    }

    @Test
    fun parseLicenseStatusReadsPanelBlock() {
        val valid = TartarusPanelSync.parseLicenseStatus(
            """{"valid":true,"label":"Tester","expiresAt":1893456000000}"""
        )
        assertTrue(valid.valid)
        assertEquals("Tester", valid.label)
        assertEquals(1893456000000L, valid.expiresAt)
        assertFalse(TartarusPanelSync.parseLicenseStatus("""{"valid":false}""").valid)
        assertFalse(TartarusPanelSync.parseLicenseStatus("not json").valid)
    }

    @Test
    fun isNewerVersionComparesDottedNumbers() {
        assertTrue(TartarusPanelSync.isNewerVersion("1.0.14", "1.0.13"))
        assertTrue(TartarusPanelSync.isNewerVersion("1.1", "1.0.13"))
        assertTrue(TartarusPanelSync.isNewerVersion("v2.0.0", "1.9.9"))
        assertFalse(TartarusPanelSync.isNewerVersion("1.0.13", "1.0.13"))
        assertFalse(TartarusPanelSync.isNewerVersion("1.0.12", "1.0.13"))
        assertFalse(TartarusPanelSync.isNewerVersion("", "1.0.13"))
        assertFalse(TartarusPanelSync.isNewerVersion("soon", "1.0.13"))
    }

    @Test
    fun heartbeatBodyAndOnlineParse() {
        val body = TartarusPanelSync.heartbeatBody("device-1", "1.0.13", "TP-TEST")
        assertTrue(body.contains("\"device\":\"device-1\""))
        assertTrue(body.contains("\"version\":\"1.0.13\""))
        assertEquals(7, TartarusPanelSync.parseOnlineUsers("""{"ok":true,"online_users":7}"""))
        assertNull(TartarusPanelSync.parseOnlineUsers("""{"ok":true}"""))
        assertNull(TartarusPanelSync.parseOnlineUsers("not json"))
    }

    @Test
    fun parseOvpnResponseExtractsBase64() {
        assertEquals(
            "Y2xpZW50Cg==",
            TartarusPanelSync.parseOvpnResponse(
                """{"id":"vg-1","ovpn_base64":"Y2xpZW50Cg=="}"""
            ),
        )
        assertNull(TartarusPanelSync.parseOvpnResponse("""{"error":"server not found"}"""))
        assertNull(TartarusPanelSync.parseOvpnResponse("not json"))
    }

    private fun encodedVpnGateProfile(remote: String): String {
        val text = """
            client
            dev tun
            proto tcp
            remote $remote 443
            <ca>
            synthetic-ca
            </ca>
        """.trimIndent()
        return java.util.Base64.getEncoder().encodeToString(text.toByteArray())
    }

    @Test
    fun parsesOfficialVpnGateCsvIntoJpKrPoolsAndKeepsSharedRelaysAsBackup() {
        val jp = encodedVpnGateProfile("1.2.3.4")
        val kr = encodedVpnGateProfile("8.8.8.8")
        val relay = encodedVpnGateProfile("9.9.9.9")
        val csv = listOf(
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64",
            "jp-volunteer,1.2.3.4,1000,50,1000000,Japan,JP,10,$jp",
            "kr-volunteer,8.8.8.8,900,60,900000,Republic of Korea,KR,8,$kr",
            // Higher advertised ping, but a shared public-vpn relay must
            // remain below individual volunteer hosts in the FreeGate UI.
            "public-vpn-jp,9.9.9.9,800,1,700000,Japan,JP,500,$relay",
            // Duplicate physical IP: keep only its highest-score record.
            "jp-duplicate,1.2.3.4,100,10,2000000,Japan,JP,2,$jp",
            // Outside the default JP+KR pool.
            "us-volunteer,4.4.4.4,2000,5,3000000,United States,US,1,$jp",
            // Non-public address must never be shown as an exit candidate.
            "private-node,192.168.1.10,3000,1,3000000,Japan,JP,1,$jp",
        ).joinToString("\n")

        val servers = TartarusPanelSync.parseVpnGateCsv(csv)

        assertEquals(3, servers.size)
        assertEquals(
            listOf("jp-volunteer", "kr-volunteer", "public-vpn-jp"),
            servers.map { it.name },
        )
        assertTrue(servers.all { it.source == "vpngate" })
        assertEquals("JP", servers[0].countryCode)
        assertEquals(1_000_000L, servers[0].speed)
        assertEquals(10, servers[0].sessions)
        assertFalse(servers[0].isPublicRelay)
        assertTrue(servers.last().isPublicRelay)
        assertEquals("9.9.9.9", servers.last().host)
        assertEquals("tcp", servers[0].proto)
        assertTrue(servers[0].ovpnBase64!!.isNotBlank())
    }

    @Test
    fun vpnGateCsvReaderHandlesQuotedCommasAndCrLf() {
        val rows = TartarusPanelSync.parseCsvRecords(
            "HostName,Operator\r\n" +
                "node-1,\"Example, Inc.\"\r\n",
        )
        assertEquals(2, rows.size)
        assertEquals(listOf("node-1", "Example, Inc."), rows[1])
    }

    @Test
    fun vpnGateCsvRejectsMalformedProfilesAndEmptyCountrySelection() {
        val csv = listOf(
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64",
            "bad-profile,1.2.3.4,100,50,1000,Japan,JP,1,not-base64",
        ).joinToString("\n")
        assertTrue(TartarusPanelSync.parseVpnGateCsv(csv).isEmpty())
        assertTrue(TartarusPanelSync.parseVpnGateCsv(csv, emptySet()).isEmpty())
        assertTrue(TartarusPanelSync.parseVpnGateCsv("not a VPN Gate CSV").isEmpty())
    }

    @Test
    fun publicFeedMergeDeduplicatesByIpAndKeepsTheLiveOpenVpnProfile() {
        val panel = TartarusPanelSync.FreeServer(
            id = "panel-1",
            host = "1.2.3.4",
            name = "Curated Japan",
            country = "Japan",
            countryCode = "JP",
            ping = 70,
            score = 10,
            proto = "tcp",
            source = "panel",
        )
        val public = panel.copy(
            id = "vpngate-1",
            name = "jp-volunteer",
            ovpnBase64 = "Y2xpZW50Cg==",
            source = "vpngate",
            speed = 1000,
        )

        val merged = TartarusPanelSync.mergeFreeServers(listOf(panel), listOf(public))

        assertEquals(1, merged.size)
        assertEquals("vpngate", merged.single().source)
        assertEquals("Y2xpZW50Cg==", merged.single().ovpnBase64)
        assertEquals("1.2.3.4", merged.single().host)
    }


    @Test
    fun rejectsReservedAddressesAndMismatchedOpenVpnEndpoints() {
        val valid = encodedVpnGateProfile("1.2.3.4")
        val mismatched = encodedVpnGateProfile("127.0.0.1")
        val csv = listOf(
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64",
            "valid-node,1.2.3.4,1000,50,1000000,Japan,JP,10,$valid",
            "documentation-node,203.0.113.10,900,60,900000,Japan,JP,8,$valid",
            "benchmark-node,198.18.0.1,800,70,800000,Japan,JP,7,$valid",
            "mismatched-node,8.8.8.8,700,80,700000,Japan,JP,6,$mismatched",
        ).joinToString("\n")

        val servers = TartarusPanelSync.parseVpnGateCsv(csv)

        assertEquals(1, servers.size)
        assertEquals("valid-node", servers.single().name)
        assertEquals("1.2.3.4", servers.single().host)
    }

}
