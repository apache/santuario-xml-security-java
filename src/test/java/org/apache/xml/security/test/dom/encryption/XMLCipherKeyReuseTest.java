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
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.xml.security.encryption.EncryptedData;
import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.keys.keyresolver.implementations.SecretKeyResolver;
import org.apache.xml.security.utils.EncryptionConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A key that an XMLCipher resolves from one document must not be used for another: each
 * document is decrypted with the key it names.
 */
class XMLCipherKeyReuseTest {

    private static final char[] PASSWORD = "password".toCharArray();

    @BeforeAll
    static void setUp() {
        org.apache.xml.security.Init.init();
    }

    @Test
    void testDecryptTwoDocumentsWithOneCipher() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();

        Document doc1 = encryptWithNewKey("first", keyPair);
        Document doc2 = encryptWithNewKey("second", keyPair);

        // One cipher, with the KEK only: the data key is resolved from each document
        XMLCipher cipher = XMLCipher.getInstance();
        cipher.init(XMLCipher.DECRYPT_MODE, null);
        cipher.setKEK(keyPair.getPrivate());

        cipher.doFinal(doc1, encryptedData(doc1));
        assertEquals("first", doc1.getDocumentElement().getTextContent());
        cipher.doFinal(doc2, encryptedData(doc2));
        assertEquals("second", doc2.getDocumentElement().getTextContent());
    }

    @Test
    void testUnwrapTwoKeysWithOneCipher() throws Exception {
        SecretKey kek1 = newAESKey();
        SecretKey kek2 = newAESKey();
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, PASSWORD);
        keyStore.setEntry("kek1", new KeyStore.SecretKeyEntry(kek1), new KeyStore.PasswordProtection(PASSWORD));
        keyStore.setEntry("kek2", new KeyStore.SecretKeyEntry(kek2), new KeyStore.PasswordProtection(PASSWORD));

        Document doc = newDocument("<doc/>");
        SecretKey dataKey1 = newAESKey();
        SecretKey dataKey2 = newAESKey();
        Element encryptedKey1 = wrap(doc, dataKey1, kek1, "kek1");
        Element encryptedKey2 = wrap(doc, dataKey2, kek2, "kek2");

        // One cipher, with no KEK: the KEK is resolved from the KeyName of each EncryptedKey
        XMLCipher cipher = XMLCipher.getInstance();
        cipher.init(XMLCipher.UNWRAP_MODE, null);
        cipher.registerInternalKeyResolver(new SecretKeyResolver(keyStore, PASSWORD));

        Key unwrapped1 = cipher.decryptKey(cipher.loadEncryptedKey(doc, encryptedKey1), XMLCipher.AES_128);
        assertArrayEquals(dataKey1.getEncoded(), unwrapped1.getEncoded());
        Key unwrapped2 = cipher.decryptKey(cipher.loadEncryptedKey(doc, encryptedKey2), XMLCipher.AES_128);
        assertArrayEquals(dataKey2.getEncoded(), unwrapped2.getEncoded());
    }

    private static Document encryptWithNewKey(String text, KeyPair keyPair) throws Exception {
        Document doc = newDocument("<doc>" + text + "</doc>");
        SecretKey dataKey = newAESKey();

        XMLCipher keyCipher = XMLCipher.getInstance(XMLCipher.RSA_OAEP);
        keyCipher.init(XMLCipher.WRAP_MODE, keyPair.getPublic());
        EncryptedKey encryptedKey = keyCipher.encryptKey(doc, dataKey);

        XMLCipher dataCipher = XMLCipher.getInstance(XMLCipher.AES_128_GCM);
        dataCipher.init(XMLCipher.ENCRYPT_MODE, dataKey);
        EncryptedData encryptedData = dataCipher.getEncryptedData();
        KeyInfo keyInfo = new KeyInfo(doc);
        keyInfo.add(encryptedKey);
        encryptedData.setKeyInfo(keyInfo);
        dataCipher.doFinal(doc, doc.getDocumentElement(), true);
        return doc;
    }

    private static Element wrap(Document doc, SecretKey key, SecretKey kek, String kekName) throws Exception {
        XMLCipher cipher = XMLCipher.getInstance(XMLCipher.AES_128_KeyWrap);
        cipher.init(XMLCipher.WRAP_MODE, kek);
        EncryptedKey encryptedKey = cipher.encryptKey(doc, key);
        KeyInfo keyInfo = new KeyInfo(doc);
        keyInfo.addKeyName(kekName);
        encryptedKey.setKeyInfo(keyInfo);
        Element element = cipher.martial(doc, encryptedKey);
        doc.getDocumentElement().appendChild(element);
        return element;
    }

    private static Element encryptedData(Document doc) {
        return (Element) doc.getElementsByTagNameNS(
            EncryptionConstants.EncryptionSpecNS, EncryptionConstants._TAG_ENCRYPTEDDATA).item(0);
    }

    private static SecretKey newAESKey() throws Exception {
        KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
        keyGenerator.init(128);
        return keyGenerator.generateKey();
    }

    private static Document newDocument(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }
}
