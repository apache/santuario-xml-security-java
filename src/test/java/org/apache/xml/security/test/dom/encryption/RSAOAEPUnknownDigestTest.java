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
package org.apache.xml.security.test.dom.encryption;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.xml.namespace.QName;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamWriter;

import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.encryption.XMLEncryptionException;
import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.ext.OutboundXMLSec;
import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.test.stax.utils.XmlReaderToWriter;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.EncryptionConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * An RSA-OAEP digest algorithm that JCEMapper does not know must be reported as such, not as a
 * NullPointerException, whether it is configured for encryption or read from an EncryptedKey.
 */
class RSAOAEPUnknownDigestTest {

    private static final String UNKNOWN_DIGEST = "urn:example:unknown-digest";

    private static KeyPair keyPair;
    private static SecretKey contentKey;

    @BeforeAll
    static void setUp() throws Exception {
        org.apache.xml.security.Init.init();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        keyPair = kpg.generateKeyPair();
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        contentKey = kg.generateKey();
    }

    @Test
    void testDomEncryptWithUnknownDigest() throws Exception {
        XMLCipher cipher = XMLCipher.getInstance(XMLCipher.RSA_OAEP, null, UNKNOWN_DIGEST);
        cipher.init(XMLCipher.WRAP_MODE, keyPair.getPublic());
        XMLEncryptionException ex = assertThrows(XMLEncryptionException.class,
            () -> cipher.encryptKey(parse("<doc/>"), contentKey, null, null, null));
        assertUnknownDigest(ex);
    }

    @Test
    void testDomDecryptWithUnknownDigest() throws Exception {
        Document doc = parse("<doc/>");
        XMLCipher wrapCipher = XMLCipher.getInstance(XMLCipher.RSA_OAEP);
        wrapCipher.init(XMLCipher.WRAP_MODE, keyPair.getPublic());
        Element encryptedKey = wrapCipher.martial(doc, wrapCipher.encryptKey(doc, contentKey));
        doc.getDocumentElement().appendChild(encryptedKey);

        // Name a digest algorithm that is not known in the (untrusted) EncryptedKey
        Element encryptionMethod = (Element) encryptedKey.getElementsByTagNameNS(
            EncryptionConstants.EncryptionSpecNS, EncryptionConstants._TAG_ENCRYPTIONMETHOD).item(0);
        Element digestMethod = doc.createElementNS(Constants.SignatureSpecNS, "ds:DigestMethod");
        digestMethod.setAttributeNS(null, Constants._ATT_ALGORITHM, UNKNOWN_DIGEST);
        encryptionMethod.appendChild(digestMethod);

        XMLCipher cipher = XMLCipher.getInstance();
        cipher.init(XMLCipher.UNWRAP_MODE, keyPair.getPrivate());
        EncryptedKey loaded = cipher.loadEncryptedKey(doc, encryptedKey);
        XMLEncryptionException ex = assertThrows(XMLEncryptionException.class,
            () -> cipher.decryptKey(loaded, XMLCipher.AES_128));
        assertUnknownDigest(ex);
    }

    @Test
    void testStaxEncryptWithUnknownDigest() throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setActions(List.of(XMLSecurityConstants.ENCRYPTION));
        properties.setEncryptionSymAlgorithm(XMLCipher.AES_128);
        properties.setEncryptionTransportKey(keyPair.getPublic());
        properties.setEncryptionKeyTransportAlgorithm(XMLCipher.RSA_OAEP);
        properties.setEncryptionKeyTransportDigestAlgorithm(UNKNOWN_DIGEST);
        properties.addEncryptionPart(new SecurePart(new QName("secret"), SecurePart.Modifier.Element));
        OutboundXMLSec outboundXMLSec = XMLSec.getOutboundXMLSec(properties);

        Exception ex = assertThrows(Exception.class, () -> {
            XMLStreamWriter writer =
                outboundXMLSec.processOutMessage(new ByteArrayOutputStream(), StandardCharsets.UTF_8.name());
            XmlReaderToWriter.writeAllAndClose(XMLInputFactory.newInstance().createXMLStreamReader(
                new ByteArrayInputStream("<doc><secret>Top secret</secret></doc>".getBytes(StandardCharsets.UTF_8))),
                writer);
        });
        for (Throwable t = ex; t != null; t = t.getCause()) {
            assertFalse(t instanceof NullPointerException, "NullPointerException in chain");
            if (t instanceof XMLSecurityException && t.getMessage().contains(UNKNOWN_DIGEST)) {
                return;
            }
        }
        fail("Unknown digest algorithm not reported", ex);
    }

    private static void assertUnknownDigest(XMLEncryptionException ex) {
        for (Throwable t = ex; t != null; t = t.getCause()) {
            if (t instanceof IllegalArgumentException) {
                assertTrue(t.getMessage().contains(UNKNOWN_DIGEST), t.getMessage());
                return;
            }
        }
        fail("Unknown digest algorithm not reported", ex);
    }

    private static Document parse(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }
}
