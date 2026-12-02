package pw.binom.ldap.transport

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.readUTF8Line
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class LdapTransportTest {
    @Test
    fun tcpConnectReadAndClose() =
        runBlocking {
            val serverSelector = SelectorManager()
            val serverSocket = aSocket(serverSelector).tcp().bind("127.0.0.1", 0)
            val serverPort = (serverSocket.localAddress as InetSocketAddress).port

            val serverPayload = "Hello, LDAP!"
            val serverJob: Job = launch(serverSelector.coroutineContext) {
                val socket = serverSocket.accept()
                val output = socket.openWriteChannel(autoFlush = true)
                output.writeStringUtf8("$serverPayload\n")
                socket.close()
            }

            try {
                val client = withTimeout(5_000) {
                    ldapConnect(
                        LdapConnectionConfig().apply {
                            host = "127.0.0.1"
                            port = serverPort
                        },
                    )
                }

                val line = withTimeout(5_000) { client.input.readUTF8Line() }
                assertEquals(serverPayload, line) // readUTF8Line strips the trailing \n

                client.close()
                serverJob.join()
                withTimeout(5_000) { client.awaitClosed() }
                assertTrue(client.closed, "client transport should be closed after close()")
            } finally {
                serverJob.cancel()
                serverSocket.close()
                serverSelector.close()
            }
        }

    /**
     * Regression test: [ldapConnect] must not attach its [SelectorManager] to the Job of
     * the caller's context. ktor parents the selector's event loop to that Job, which on
     * Apple targets makes the caller's own scope unable to finish after close(). Handing
     * over an already-cancelled Job makes the leak visible as an immediate, deterministic
     * failure on every platform instead of a silent hang on one.
     */
    @Test
    fun connectIgnoresCancelledJobFromCallerContext() =
        runBlocking {
            val serverSelector = SelectorManager()
            val serverSocket = aSocket(serverSelector).tcp().bind("127.0.0.1", 0)
            val port4 = (serverSocket.localAddress as InetSocketAddress).port
            val echo: Job = launch(serverSelector.coroutineContext) {
                val socket = serverSocket.accept()
                socket.openWriteChannel(autoFlush = true).writeStringUtf8("ok\n")
            }
            val deadJob = Job()
            deadJob.cancel()

            try {
                val client = withTimeout(5_000) {
                    ldapConnect(
                        LdapConnectionConfig().apply {
                            host = "127.0.0.1"
                            port = port4
                            coroutineContext = deadJob
                        },
                    )
                }
                val line = withTimeout(5_000) { client.input.readUTF8Line() }
                // Reaching this line is the assertion: a selector parented to deadJob would
                // have been cancelled outright, failing the connect or the read above.
                assertEquals("ok", line)
                client.close()
            } finally {
                echo.cancel()
                serverSocket.close()
                serverSelector.close()
            }
        }

    /**
     * Regression test for the original symptom, which was a hang rather than an error: the
     * caller's scope never finished after a successful close(). Checked with join(), not
     * await() — await() only waits for the coroutine's *result*, which is ready long before
     * the Job completes, so it would pass even on a leaking selector.
     *
     * The coroutine under test runs under its own supervisor, deliberately not under this
     * runBlocking job: a leaking selector can never be cancelled, so as a child of the test
     * runner it would hang the whole suite instead of failing this one test.
     */
    @Test
    fun connectScopeFinishesAfterClose() =
        runBlocking {
            val serverSelector = SelectorManager()
            val serverSocket = aSocket(serverSelector).tcp().bind("127.0.0.1", 0)
            val port3 = (serverSocket.localAddress as InetSocketAddress).port
            val job: Job = launch(serverSelector.coroutineContext) {
                val socket = serverSocket.accept()
                socket.openReadChannel().readUTF8Line()
            }
            val caller = CoroutineScope(Dispatchers.Default + SupervisorJob())

            try {
                val scopeJob: Job = caller.launch {
                    coroutineScope {
                        val client = ldapConnect(
                            LdapConnectionConfig().apply {
                                host = "127.0.0.1"
                                port = port3
                                // A caller's real context, Job included.
                                coroutineContext = currentCoroutineContext()
                            },
                        )
                        client.close()
                    }
                }
                val finished = withTimeoutOrNull(10_000) {
                    scopeJob.join()
                    true
                }
                assertTrue(
                    finished == true,
                    "the caller's coroutineScope never finished after LdapTransport.close(): " +
                        "the transport's selector leaked as a child of the caller's context",
                )
            } finally {
                job.cancel()
                serverSocket.close()
                serverSelector.close()
                caller.cancel()
            }
        }

    @Test
    fun closeIsIdempotent() =
        runBlocking {
            val serverSelector = SelectorManager()
            val serverSocket = aSocket(serverSelector).tcp().bind("127.0.0.1", 0)
            val port2 = (serverSocket.localAddress as InetSocketAddress).port

            val serverJob: Job = launch(serverSelector.coroutineContext) {
                val socket = serverSocket.accept()
                socket.openReadChannel().readUTF8Line()
            }

            try {
                val client = withTimeout(5_000) {
                    ldapConnect(
                        LdapConnectionConfig().apply {
                            host = "127.0.0.1"
                            port = port2
                        },
                    )
                }
                client.close()
                client.close()
                withTimeout(5_000) { client.awaitClosed() }
                assertTrue(client.closed)
            } finally {
                serverJob.cancel()
                serverSocket.close()
                serverSelector.close()
            }
        }

    @Test
    fun defaultPorts() {
        val tcpConfig = LdapConnectionConfig()
        assertFalse(tcpConfig.ssl)
        assertEquals(0, tcpConfig.port)

        val tlsConfig = LdapConnectionConfig().apply { ssl = true }
        assertTrue(tlsConfig.ssl)
        assertEquals(0, tlsConfig.port)
    }
}
