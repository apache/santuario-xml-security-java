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
package org.apache.xml.security.test.stax.encryption;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.NoSuchProviderException;

import javax.crypto.KeyGenerator;
import javax.xml.namespace.QName;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamReader;
import javax.xml.stream.XMLStreamWriter;

import org.apache.xml.security.algorithms.JCEMapper;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.stax.ext.OutboundXMLSec;
import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.test.stax.utils.XmlReaderToWriter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * The StAX encryptor must use the JCE provider that JCEMapper configures for an algorithm, as the
 * DOM API and the StAX decryptor do.
 */
class EncryptionProviderTest {

    private static final String MISSING_PROVIDER = "NoSuchProviderForTest";

    @BeforeAll
    static void setUp() {
        org.apache.xml.security.stax.ext.XMLSec.init();
    }

    @AfterEach
    void restoreAlgorithms() {
        JCEMapper.registerDefaultAlgorithms();
    }

    @Test
    void testSymmetricCipherUsesConfiguredProvider() throws Exception {
        JCEMapper.register(XMLCipher.AES_128, new JCEMapper.Algorithm(
            "AES", "AES/CBC/ISO10126Padding", "BlockEncryption", 128, 128, MISSING_PROVIDER));
        assertMissingProvider(newProperties());
    }

    @Test
    void testKeyTransportCipherUsesConfiguredProvider() throws Exception {
        JCEMapper.register(XMLCipher.RSA_OAEP, new JCEMapper.Algorithm(
            "RSA", "RSA/ECB/OAEPPadding", "KeyTransport", 0, 0, MISSING_PROVIDER));
        XMLSecurityProperties properties = newProperties();
        // A session key is only generated, and wrapped, when none is configured
        properties.setEncryptionKey(null);
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        properties.setEncryptionTransportKey(kpg.generateKeyPair().getPublic());
        properties.setEncryptionKeyTransportAlgorithm(XMLCipher.RSA_OAEP);
        assertMissingProvider(properties);
    }

    private static XMLSecurityProperties newProperties() throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.addAction(XMLSecurityConstants.ENCRYPTION);
        KeyGenerator keygen = KeyGenerator.getInstance("AES");
        keygen.init(128);
        properties.setEncryptionKey(keygen.generateKey());
        properties.setEncryptionSymAlgorithm(XMLCipher.AES_128);
        properties.addEncryptionPart(new SecurePart(new QName("secret"), SecurePart.Modifier.Element));
        return properties;
    }

    private static void assertMissingProvider(XMLSecurityProperties properties) throws Exception {
        OutboundXMLSec outboundXMLSec = XMLSec.getOutboundXMLSec(properties);
        Exception ex = assertThrows(Exception.class, () -> {
            XMLStreamWriter writer =
                outboundXMLSec.processOutMessage(new ByteArrayOutputStream(), StandardCharsets.UTF_8.name());
            XMLStreamReader reader = XMLInputFactory.newInstance().createXMLStreamReader(
                new ByteArrayInputStream("<doc><secret>Top secret</secret></doc>".getBytes(StandardCharsets.UTF_8)));
            XmlReaderToWriter.writeAll(reader, writer);
            writer.close();
            reader.close();
        });
        for (Throwable t = ex; t != null; t = t.getCause()) {
            if (t instanceof NoSuchProviderException) {
                assertTrue(t.getMessage().contains(MISSING_PROVIDER), t.getMessage());
                return;
            }
        }
        fail("Configured provider not used", ex);
    }
}
