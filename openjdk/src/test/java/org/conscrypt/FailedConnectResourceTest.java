/*
 * Copyright (C) 2026 The Conscrypt Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.conscrypt;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.lang.reflect.Field;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Regression tests for issues #835 and #984: an engine socket whose TCP {@code connect()}
 * fails must release its native {@code SSL*}/{@code BIO*} resources immediately instead of
 * waiting for the engine finalizer, which lags badly under connection-failure load (e.g. a
 * JDBC pool retrying against a database outage) and lets native memory grow without bound.
 */
public class FailedConnectResourceTest {
    private SSLContext clientContext;
    private ServerSocket serverSocket;
    private Thread serverThread;

    @BeforeClass
    public static void setUpClass() {
        TestUtils.installConscryptAsDefaultProvider();
    }

    @Before
    public void setUp() throws Exception {
        clientContext = TestUtils.newClientSslContext(TestUtils.getConscryptProvider());
        // Server listens on an ephemeral port but nobody is guaranteed to handshake with it
        // in every test, so it is only started lazily by successfulHandshakeStillWorks.
    }

    @After
    public void tearDown() throws Exception {
        if (serverSocket != null) {
            serverSocket.close();
        }
        if (serverThread != null) {
            serverThread.interrupt();
        }
    }

    /**
     * #984: after a refused connect, the engine's native SSL and BIO objects must already be
     * freed (not deferred to the finalizer).
     */
    @Test
    public void failedConnectFreesNativeResources() throws Exception {
        SSLSocketFactory factory = (SSLSocketFactory) clientContext.getSocketFactory();
        SSLSocket socket = (SSLSocket) factory.createSocket();

        try {
            socket.connect(new InetSocketAddress("localhost", pickClosedPort()), 2000);
            fail("Expected the connect to be refused");
        } catch (ConnectException expected) {
            // Connection refused: the port has no listener.
        }

        assertEquals("socket must be closed after a failed connect",
                true, socket.isClosed());
        assertEquals("engine SSL* must be freed immediately after a failed connect",
                0L, sslPointer(socket));
        assertEquals("engine network BIO* must be freed immediately after a failed connect",
                0L, bioPointer(socket));
    }

    /**
     * The original connect failure must still reach the caller unchanged (the cleanup must not
     * replace it).
     */
    @Test
    public void failedConnectPropagatesOriginalException() throws Exception {
        SSLSocketFactory factory = (SSLSocketFactory) clientContext.getSocketFactory();
        SSLSocket socket = (SSLSocket) factory.createSocket();
        try {
            socket.connect(new InetSocketAddress("localhost", pickClosedPort()), 2000);
            fail("Expected the connect to be refused");
        } catch (IOException expected) {
            assertTrue("expected a ConnectException, got: " + expected,
                    expected instanceof ConnectException);
        } finally {
            socket.close();
        }
    }

    /**
     * Retrying connect() on a socket whose connect failed throws {@code SocketException:
     * Socket closed} — the same behavior as stock JSSE (java.net.Socket closes its underlying
     * impl after a failed connect), so no caller-visible retry capability is lost.
     */
    @Test
    public void retryAfterFailedConnectMatchesStockJsse() throws Exception {
        SSLSocketFactory factory = (SSLSocketFactory) clientContext.getSocketFactory();
        SSLSocket socket = (SSLSocket) factory.createSocket();
        try {
            socket.connect(new InetSocketAddress("localhost", pickClosedPort()), 2000);
            fail("Expected the connect to be refused");
        } catch (ConnectException expected) {
            // expected
        }
        try {
            socket.connect(new InetSocketAddress("localhost", pickClosedPort()), 2000);
            fail("Expected the retry to fail like stock JSSE does");
        } catch (SocketException expected) {
            // Stock JSSE also throws SocketException("Socket is closed") here.
            assertTrue(String.valueOf(expected.getMessage()),
                    String.valueOf(expected.getMessage()).contains("closed"));
        } finally {
            socket.close();
        }
    }

    /**
     * Regression guard: a successful connect + handshake still works after the connect()
     * changes.
     */
    @Test
    public void successfulHandshakeStillWorks() throws Exception {
        startTlsServer();
        SSLSocketFactory factory = (SSLSocketFactory) clientContext.getSocketFactory();
        try (SSLSocket socket = (SSLSocket) factory.createSocket()) {
            socket.connect(
                    new InetSocketAddress("localhost", serverSocket.getLocalPort()), 5000);
            socket.setSoTimeout(10000);
            socket.startHandshake();
            BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
            assertEquals("Hello", in.readLine());
            assertFalse(socket.isClosed());
            // Native resources must still be alive while the socket is open.
            assertTrue("SSL* must still be alive while connected", sslPointer(socket) != 0);
            assertTrue("BIO* must still be alive while connected", bioPointer(socket) != 0);
            // Note: closing the SSL input stream closes the socket by design.
            in.close();
        }
        // And they must be released on a graceful close (existing behavior, unchanged).
    }

    // ------------------------------------------------------------------ helpers

    private static int pickClosedPort() throws IOException {
        // Bind and immediately close to obtain a port nobody listens on.
        ServerSocket s = new ServerSocket(0);
        int port = s.getLocalPort();
        s.close();
        return port;
    }

    private void startTlsServer() throws Exception {
        SSLContext serverContext = TestUtils.newServerSslContext(TestUtils.getConscryptProvider());
        serverSocket = serverContext.getServerSocketFactory().createServerSocket(0);
        serverThread = new Thread(() -> {
            while (!serverSocket.isClosed()) {
                try (Socket s = serverSocket.accept()) {
                    try (PrintWriter w = new PrintWriter(s.getOutputStream())) {
                        w.println("Hello");
                        w.flush();
                    }
                } catch (IOException e) {
                    return;
                }
            }
        });
        serverThread.setDaemon(true);
        serverThread.start();
    }

    /** Returns the native {@code ssl} pointer of the engine inside {@code socket} (0 = freed). */
    private static long sslPointer(SSLSocket socket) throws Exception {
        Object engine = getFieldRecursive(socket, "engine");
        Object ssl = getFieldRecursive(engine, "ssl");
        Field f = ssl.getClass().getDeclaredField("ssl");
        f.setAccessible(true);
        return (Long) f.get(ssl);
    }

    /** Returns the native {@code bio} pointer of the engine's network BIO (0 = freed). */
    private static long bioPointer(SSLSocket socket) throws Exception {
        Object engine = getFieldRecursive(socket, "engine");
        Object bio = getFieldRecursive(engine, "networkBio");
        Field f = bio.getClass().getDeclaredField("bio");
        f.setAccessible(true);
        return (Long) f.get(bio);
    }

    private static Object getFieldRecursive(Object obj, String name) throws Exception {
        assertNotNull("expected field owner for " + name, obj);
        Class<?> c = obj.getClass();
        while (c != null) {
            try {
                Field f = c.getDeclaredField(name);
                f.setAccessible(true);
                return f.get(obj);
            } catch (NoSuchFieldException e) {
                c = c.getSuperclass();
            }
        }
        throw new NoSuchFieldException(name + " in " + obj.getClass());
    }
}