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
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;

import javax.crypto.KeyGenerator;
import javax.xml.namespace.QName;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamWriter;

import org.apache.xml.security.algorithms.JCEMapper;
import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.ext.OutboundXMLSec;
import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.test.stax.utils.XmlReaderToWriter;
import org.apache.xml.security.utils.EncryptionConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The StAX encryptor must use a key of the length that the encryption algorithm names, whether it
 * generates the key or the caller configures it.
 */
class EncryptionKeyLengthTest {

    /**
     * A block cipher whose key generator does not default to the length of the algorithm, as
     * Camellia's does not for camellia192 and camellia256. Blowfish defaults to 128 bits.
     */
    private static final String BLOWFISH_192 = "urn:example:blowfish192-cbc";

    private static KeyPair transportKeyPair;

    @BeforeAll
    static void setUp() throws Exception {
        org.apache.xml.security.Init.init();
        XMLSec.init();
        JCEMapper.register(BLOWFISH_192, new JCEMapper.Algorithm(
            "Blowfish", "Blowfish/CBC/PKCS5Padding", "BlockEncryption", 192, 64));
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        transportKeyPair = kpg.generateKeyPair();
    }

    @Test
    void testGeneratedKeyHasAlgorithmKeyLength() throws Exception {
        XMLSecurityProperties properties = newProperties(BLOWFISH_192);
        properties.setEncryptionTransportKey(transportKeyPair.getPublic());
        properties.setEncryptionKeyTransportAlgorithm(XMLCipher.RSA_OAEP);
        Document document = encrypt(properties);

        // Unwrap the generated session key to see its length
        Element encryptedKeyElement = (Element) document.getElementsByTagNameNS(
            EncryptionConstants.EncryptionSpecNS, EncryptionConstants._TAG_ENCRYPTEDKEY).item(0);
        XMLCipher cipher = XMLCipher.getInstance();
        cipher.init(XMLCipher.UNWRAP_MODE, transportKeyPair.getPrivate());
        EncryptedKey encryptedKey = cipher.loadEncryptedKey(document, encryptedKeyElement);
        Key sessionKey = cipher.decryptKey(encryptedKey, BLOWFISH_192);
        assertEquals(192, sessionKey.getEncoded().length * 8);
    }

    @Test
    void testConfiguredKeyOfOtherLengthRejected() throws Exception {
        XMLSecurityProperties properties = newProperties(XMLCipher.AES_256);
        KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
        keyGenerator.init(128);
        properties.setEncryptionKey(keyGenerator.generateKey());

        XMLSecurityException ex = assertThrows(XMLSecurityException.class, () -> encrypt(properties));
        assertTrue(ex.getMessage().contains("128") && ex.getMessage().contains("256"), ex.getMessage());
    }

    private static XMLSecurityProperties newProperties(String algorithm) {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setActions(List.of(XMLSecurityConstants.ENCRYPTION));
        properties.setEncryptionSymAlgorithm(algorithm);
        properties.addEncryptionPart(new SecurePart(new QName("secret"), SecurePart.Modifier.Element));
        return properties;
    }

    private static Document encrypt(XMLSecurityProperties properties) throws Exception {
        OutboundXMLSec outboundXMLSec = XMLSec.getOutboundXMLSec(properties);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        XMLStreamWriter writer = outboundXMLSec.processOutMessage(out, StandardCharsets.UTF_8.name());
        XmlReaderToWriter.writeAllAndClose(XMLInputFactory.newInstance().createXMLStreamReader(
            new ByteArrayInputStream("<doc><secret>Top secret</secret></doc>".getBytes(StandardCharsets.UTF_8))),
            writer);
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder().parse(new ByteArrayInputStream(out.toByteArray()));
    }
}
