/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.xml.security.test.stax.signature;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyStore;
import java.security.cert.X509Certificate;

import javax.xml.stream.XMLStreamWriter;

import org.apache.xml.security.stax.config.Init;
import org.apache.xml.security.stax.ext.OutboundXMLSec;
import org.apache.xml.security.stax.ext.ResourceResolver;
import org.apache.xml.security.stax.ext.ResourceResolverLookup;
import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.ext.XMLSecurityUtils;
import org.apache.xml.security.stax.ext.stax.XMLSecStartElement;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests that the stream of a signed external reference is closed after it has been digested,
 * whether or not digesting it succeeds.
 */
class ExternalReferenceStreamCloseTest {

    private static final String TRACKING_RESOLVER = "<Resolver JAVACLASS=\""
        + TrackingResolver.class.getName() + "\" DESCRIPTION=\"test\"/>";

    private static TrackingInputStream lastStream;
    private static boolean failOnRead;

    @BeforeEach
    void setUp(@TempDir Path dir) throws Exception {
        //XMLSec loads the default configuration when it is first initialised, so do that first
        Class.forName(XMLSec.class.getName());
        //register a resolver for the tracked: scheme in front of the default ones
        String config;
        try (InputStream is = getClass().getClassLoader().getResourceAsStream("security-config.xml")) {
            ByteArrayOutputStream configBytes = new ByteArrayOutputStream();
            XMLSecurityUtils.copy(is, configBytes);
            config = new String(configBytes.toByteArray(), StandardCharsets.UTF_8);
        }
        config = config.replace("<ResourceResolvers>", "<ResourceResolvers>" + TRACKING_RESOLVER);
        Path configFile = dir.resolve("security-config-tracking-resolver.xml");
        Files.write(configFile, config.getBytes(StandardCharsets.UTF_8));
        Init.init(configFile.toUri(), this.getClass());
        lastStream = null;
        failOnRead = false;
    }

    @AfterEach
    void tearDown() throws Exception {
        Init.init(getClass().getClassLoader().getResource("security-config.xml").toURI(), this.getClass());
    }

    @Test
    void testStreamClosedAfterDigest() throws Exception {
        sign();
        assertTrue(lastStream.closed);
    }

    @Test
    void testStreamClosedWhenDigestFails() throws Exception {
        failOnRead = true;
        assertThrows(Exception.class, this::sign);
        assertTrue(lastStream.closed);
    }

    private void sign() throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.addAction(XMLSecurityConstants.SIGNATURE);
        KeyStore keyStore = KeyStore.getInstance("jks");
        try (InputStream keyStoreStream = this.getClass().getClassLoader()
                .getResource("transmitter.jks").openStream()) {
            keyStore.load(keyStoreStream, "default".toCharArray());
        }
        Key key = keyStore.getKey("transmitter", "default".toCharArray());
        properties.setSignatureKey(key);
        properties.setSignatureCerts(
            new X509Certificate[]{(X509Certificate) keyStore.getCertificate("transmitter")});
        properties.addSignaturePart(new SecurePart("tracked:data", null, XMLSecurityConstants.NS_XMLDSIG_SHA1));

        OutboundXMLSec outboundXMLSec = XMLSec.getOutboundXMLSec(properties);
        XMLStreamWriter writer =
            outboundXMLSec.processOutMessage(new ByteArrayOutputStream(), StandardCharsets.UTF_8.name());
        writer.writeStartDocument();
        writer.writeStartElement("root");
        writer.writeEndElement();
        writer.writeEndDocument();
        writer.close();
    }

    static final class TrackingInputStream extends ByteArrayInputStream {
        boolean closed;

        TrackingInputStream() {
            super("data".getBytes(StandardCharsets.UTF_8));
        }

        @Override
        public synchronized int read(byte[] b, int off, int len) {
            if (failOnRead) {
                throw new IllegalStateException(new IOException("read failed"));
            }
            return super.read(b, off, len);
        }

        @Override
        public void close() throws IOException {
            closed = true;
            super.close();
        }
    }

    public static final class TrackingResolver implements ResourceResolver, ResourceResolverLookup {

        @Override
        public ResourceResolverLookup canResolve(String uri, String baseURI) {
            return uri != null && uri.startsWith("tracked:") ? this : null;
        }

        @Override
        public ResourceResolver newInstance(String uri, String baseURI) {
            return this;
        }

        @Override
        public boolean isSameDocumentReference() {
            return false;
        }

        @Override
        public boolean matches(XMLSecStartElement xmlSecStartElement) {
            return false;
        }

        @Override
        public InputStream getInputStreamFromExternalReference() {
            lastStream = new TrackingInputStream();
            return lastStream;
        }
    }
}
