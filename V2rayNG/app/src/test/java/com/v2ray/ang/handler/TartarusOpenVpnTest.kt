package com.v2ray.ang.handler

import com.v2ray.ang.handler.TartarusOpenVpn.OpenVpnState
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Unit tests for [TartarusOpenVpn.mapDetailStatus]: the ics-openvpn
 * `detailstatus` broadcast values become engine state. The state must
 * be real, never optimistic: only CONNECTED is connected.
 */
class TartarusOpenVpnTest {

    @Test
    fun connectedIsTheOnlyConnectedState() {
        assertTrue(TartarusOpenVpn.mapDetailStatus("CONNECTED") is OpenVpnState.Connected)
    }

    @Test
    fun terminalStatesAreIdle() {
        for (detail in listOf("DISCONNECTED", "EXITING", "NOPROCESS")) {
            assertEquals(
                OpenVpnState.Idle,
                TartarusOpenVpn.mapDetailStatus(detail),
                "$detail must be idle",
            )
        }
    }

    @Test
    fun authFailureIsAFailure() {
        assertTrue(TartarusOpenVpn.mapDetailStatus("AUTH_FAILED") is OpenVpnState.Failed)
    }

    @Test
    fun intermediateStatesAreStillConnecting() {
        for (detail in listOf("CONNECTING", "WAIT", "AUTH", "GET_CONFIG", "ASSIGN_IP", "RECONNECTING")) {
            assertTrue(
                TartarusOpenVpn.mapDetailStatus(detail) is OpenVpnState.Connecting,
                "$detail must still be connecting",
            )
        }
    }

    @Test
    fun commentedAuthUserPassIsUncommentedAndNeedsCredentials() {
        val config = "client\nproto tcp\n#auth-user-pass\ncipher AES-128-CBC\n"
        val (effective, needsAuth) = TartarusOpenVpn.applyVpnGateAuth(config)
        assertTrue(needsAuth, "a commented #auth-user-pass must request credentials")
        assertTrue(effective.contains("\nauth-user-pass\n"), "the directive must be active in the result")
        assertTrue(!effective.contains("#auth-user-pass"), "no commented directive must remain")
        assertTrue(effective.startsWith("script-security 0\n"), "script execution must be disabled")
    }

    @Test
    fun alreadyActiveAuthUserPassIsLeftAlone() {
        val config = "client\nauth-user-pass\nproto tcp\n"
        val (effective, needsAuth) = TartarusOpenVpn.applyVpnGateAuth(config)
        assertTrue(needsAuth, "VPN Gate credentials must be applied to an active auth directive too")
        assertTrue(effective.contains("\nauth-user-pass\n"))
        assertTrue(!effective.contains("auth-user-pass /"), "remote credential file paths must not be trusted")
        assertTrue(effective.startsWith("script-security 0\n"))
    }

    @Test
    fun configWithoutAuthDirectiveIsUnchanged() {
        val config = "client\nproto tcp\ncipher AES-128-CBC\n"
        val (effective, needsAuth) = TartarusOpenVpn.applyVpnGateAuth(config)
        assertTrue(!needsAuth, "no directive means no credentials to supply")
        assertTrue(effective.startsWith("script-security 0\n"))
        assertTrue(effective.contains("client\nproto tcp\ncipher AES-128-CBC"))
        assertTrue(!effective.contains("auth-user-pass"))
    }

    @Test
    fun dangerousVolunteerDirectivesAreRemovedButInlineCertificateIsPreserved() {
        val config = """
            client
            script-security 2
            up /tmp/volunteer-script.sh
            plugin /tmp/volunteer-plugin.so
            management 127.0.0.1 5555
            route 1.2.3.4 255.255.255.255
            redirect-gateway def1 bypass-dhcp
            redirect-gateway def1 net_gateway
            remote example.org 443
            <ca>
            synthetic-certificate
            </ca>
            <connection>
            plugin /tmp/hidden-plugin.so
            management 127.0.0.1 5555
            </connection>
            #auth-user-pass
        """.trimIndent()

        val (effective, needsAuth) = TartarusOpenVpn.applyVpnGateAuth(config)

        assertTrue(needsAuth)
        assertTrue(effective.startsWith("script-security 0\n"))
        assertTrue(effective.contains("<ca>\nsynthetic-certificate\n</ca>"))
        assertTrue(!effective.contains("<connection>"))
        assertTrue(!effective.contains("hidden-plugin"))
        assertTrue(!effective.contains("management"))
        assertTrue(effective.contains("remote example.org 443"))
        assertTrue(effective.contains("redirect-gateway def1 bypass-dhcp"))
        assertTrue(!effective.contains("net_gateway"), "unsafe redirect options must be removed")
        assertTrue(!effective.contains("script-security 2"))
        assertTrue(!effective.contains("volunteer-script"))
        assertTrue(!effective.contains("plugin"))
        assertTrue(!effective.contains("management"))
        assertTrue(!effective.contains("route 1.2.3.4"))
    }

}
