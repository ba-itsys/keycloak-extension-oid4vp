/*
 * Copyright 2026 Bundesagentur für Arbeit
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package de.arbeitsagentur.keycloak.oid4vp.verification;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import de.arbeitsagentur.keycloak.oid4vp.trust.TestCertificates;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@Timeout(10)
class CrlDownloadTest {

    private static final byte[] CRL = {1, 2, 3};

    @ParameterizedTest
    @ValueSource(ints = {301, 308})
    void followsAPermanentRedirectFromHttpToHttps(int code) throws Exception {
        try (LocalServers servers = new LocalServers()) {
            String target = servers.https("/ca.crl", crl());
            String source = servers.http("/ca.crl", redirect(code, target));

            assertThat(CrlVerifier.download(servers.client(), source)).isEqualTo(CRL);
        }
    }

    @Test
    void followsAPermanentRedirectFromHttpsToHttp() throws Exception {
        try (LocalServers servers = new LocalServers()) {
            String target = servers.http("/ca.crl", crl());
            String source = servers.https("/ca.crl", redirect(301, target));

            assertThat(CrlVerifier.download(servers.client(), source)).isEqualTo(CRL);
        }
    }

    @Test
    void rejectsARedirectToAFile() throws Exception {
        try (LocalServers servers = new LocalServers()) {
            String source = servers.http("/ca.crl", redirect(301, "file:///etc/hosts"));

            assertThatThrownBy(() -> CrlVerifier.download(servers.client(), source))
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("valid host name");
        }
    }

    @Test
    void followsARelativeLocation() throws Exception {
        try (LocalServers servers = new LocalServers()) {
            servers.http("/current/ca.crl", crl());
            String source = servers.http("/old/ca.crl", redirect(301, "/current/ca.crl"));

            assertThat(CrlVerifier.download(servers.client(), source)).isEqualTo(CRL);
        }
    }

    @Test
    void followsFiveRedirects() throws Exception {
        try (LocalServers servers = new LocalServers()) {
            String source = servers.http("/hop", redirectChain(5));

            assertThat(CrlVerifier.download(servers.client(), source + "/0")).isEqualTo(CRL);
        }
    }

    @Test
    void rejectsASixthRedirect() throws Exception {
        try (LocalServers servers = new LocalServers()) {
            String source = servers.http("/hop", redirectChain(6));

            assertThatThrownBy(() -> CrlVerifier.download(servers.client(), source + "/0"))
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("more than 5 redirects");
        }
    }

    @Test
    void stopsARedirectLoop() throws Exception {
        try (LocalServers servers = new LocalServers()) {
            AtomicInteger requests = new AtomicInteger();
            String source = servers.http("/loop.crl", exchange -> {
                requests.incrementAndGet();
                redirect(301, "/loop.crl").handle(exchange);
            });

            assertThatThrownBy(() -> CrlVerifier.download(servers.client(), source))
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("Circular redirect");
            assertThat(requests).hasValue(2);
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {301, 308})
    void rejectsAPermanentRedirectWithoutLocation(int code) throws Exception {
        try (LocalServers servers = new LocalServers()) {
            String source = servers.http("/ca.crl", status(code));

            assertThatThrownBy(() -> CrlVerifier.download(servers.client(), source))
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("no location header");
        }
    }

    @Test
    void rejectsAnInvalidLocation() throws Exception {
        try (LocalServers servers = new LocalServers()) {
            String source = servers.http("/ca.crl", redirect(301, "http://local host/ca.crl"));

            assertThatThrownBy(() -> CrlVerifier.download(servers.client(), source))
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("Invalid redirect URI");
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {302, 303, 307})
    void doesNotFollowOtherRedirects(int code) throws Exception {
        try (LocalServers servers = new LocalServers()) {
            String target = servers.http("/current/ca.crl", crl());
            String source = servers.http("/ca.crl", redirect(code, target));

            assertThatThrownBy(() -> CrlVerifier.download(servers.client(), source))
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("HTTP " + code);
        }
    }

    @Test
    void rejectsAnErrorStatus() throws Exception {
        try (LocalServers servers = new LocalServers()) {
            String source = servers.http("/ca.crl", status(404));

            assertThatThrownBy(() -> CrlVerifier.download(servers.client(), source))
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("HTTP 404");
        }
    }

    private static HttpHandler crl() {
        return exchange -> {
            exchange.sendResponseHeaders(200, CRL.length);
            try (OutputStream body = exchange.getResponseBody()) {
                body.write(CRL);
            }
        };
    }

    private static HttpHandler redirect(int code, String location) {
        return exchange -> {
            exchange.getResponseHeaders().add("Location", location);
            status(code).handle(exchange);
        };
    }

    private static HttpHandler status(int code) {
        return exchange -> {
            exchange.sendResponseHeaders(code, -1);
            exchange.close();
        };
    }

    // Serves /hop/0 to /hop/<redirects - 1> as redirects to the next hop and /hop/<redirects> as the CRL.
    private static HttpHandler redirectChain(int redirects) {
        return exchange -> {
            String path = exchange.getRequestURI().getPath();
            int hop = Integer.parseInt(path.substring(path.lastIndexOf('/') + 1));
            HttpHandler next = hop < redirects ? redirect(301, "/hop/" + (hop + 1)) : crl();
            next.handle(exchange);
        };
    }

    // Runs an http and an https server on localhost, and a client that trusts the https server and
    // follows no redirect itself, like Keycloak's client.
    private static final class LocalServers implements AutoCloseable {

        private static final char[] PASSWORD = "changeit".toCharArray();

        private final HttpServer http;
        private final HttpsServer https;
        private final CloseableHttpClient client;

        LocalServers() throws Exception {
            KeyPair keyPair = TestCertificates.generateKeyPair();
            X509Certificate certificate = TestCertificates.selfSignedTlsServer(keyPair, "localhost");

            KeyStore keys = KeyStore.getInstance("PKCS12");
            keys.load(null, null);
            keys.setKeyEntry("tls", keyPair.getPrivate(), PASSWORD, new X509Certificate[] {certificate});
            KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyManagers.init(keys, PASSWORD);
            SSLContext serverContext = SSLContext.getInstance("TLS");
            serverContext.init(keyManagers.getKeyManagers(), null, null);

            KeyStore trusted = KeyStore.getInstance("PKCS12");
            trusted.load(null, null);
            trusted.setCertificateEntry("tls", certificate);
            TrustManagerFactory trustManagers =
                    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trustManagers.init(trusted);
            SSLContext clientContext = SSLContext.getInstance("TLS");
            clientContext.init(null, trustManagers.getTrustManagers(), null);

            InetSocketAddress loopback = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);
            http = HttpServer.create(loopback, 0);
            https = HttpsServer.create(loopback, 0);
            https.setHttpsConfigurator(new HttpsConfigurator(serverContext));
            http.start();
            https.start();
            client = HttpClients.custom()
                    .setSSLContext(clientContext)
                    .disableRedirectHandling()
                    .build();
        }

        CloseableHttpClient client() {
            return client;
        }

        String http(String path, HttpHandler handler) {
            http.createContext(path, handler);
            return "http://localhost:" + http.getAddress().getPort() + path;
        }

        String https(String path, HttpHandler handler) {
            https.createContext(path, handler);
            return "https://localhost:" + https.getAddress().getPort() + path;
        }

        @Override
        public void close() throws IOException {
            client.close();
            http.stop(0);
            https.stop(0);
        }
    }
}
