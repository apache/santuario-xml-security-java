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
import java.nio.charset.StandardCharsets;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.xml.security.encryption.EncryptedData;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.encryption.XMLEncryptionException;
import org.apache.xml.security.utils.EncryptionConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Argument checks and state carried between operations on one XMLCipher.
 */
class XMLCipherReuseTest {

    private static SecretKey key;

    @BeforeAll
    static void setUp() throws Exception {
        org.apache.xml.security.Init.init();
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        key = kg.generateKey();
    }

    @Test
    void testTypeNotCarriedOverToNextEncryption() throws Exception {
        Document doc = parse("<doc><secret>Top secret</secret></doc>");
        XMLCipher cipher = XMLCipher.getInstance(XMLCipher.AES_128_GCM);
        cipher.init(XMLCipher.ENCRYPT_MODE, key);

        EncryptedData first = cipher.encryptData(doc, (Element) doc.getDocumentElement().getFirstChild());
        assertEquals(EncryptionConstants.TYPE_ELEMENT, first.getType());

        // Arbitrary octets of no declared type, encrypted with the same cipher
        EncryptedData second = cipher.encryptData(doc, null,
            new ByteArrayInputStream("octets".getBytes(StandardCharsets.UTF_8)));
        assertNull(second.getType());
    }

    @Test
    void testLoadEncryptedKeyNullElement() throws Exception {
        XMLCipher cipher = XMLCipher.getInstance();
        cipher.init(XMLCipher.UNWRAP_MODE, null);

        XMLEncryptionException ex =
            assertThrows(XMLEncryptionException.class, () -> cipher.loadEncryptedKey(null));
        assertEquals("Element unexpectedly null...", ex.getMessage());
        ex = assertThrows(XMLEncryptionException.class,
            () -> cipher.loadEncryptedKey(parse("<doc/>"), null));
        assertEquals("Element unexpectedly null...", ex.getMessage());
    }

    private static Document parse(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }
}
