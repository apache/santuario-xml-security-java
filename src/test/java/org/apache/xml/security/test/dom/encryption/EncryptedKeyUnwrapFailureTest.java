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
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.xml.security.encryption.EncryptedData;
import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.encryption.XMLEncryptionException;
import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.utils.EncryptionConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * When XMLCipher resolves the content key from an EncryptedKey, a key transport failure must not be
 * reported differently from a key that unwraps but does not decrypt the data. Otherwise an RSA v1.5
 * EncryptedKey can be used as a Bleichenbacher padding oracle. The StAX stack already answers a failed
 * unwrap with a random key.
 */
class EncryptedKeyUnwrapFailureTest {

    private static final String XENC = EncryptionConstants.EncryptionSpecNS;
    private static final String SECRET = "Top secret";

    private static KeyPair recipient;
    private static KeyPair otherRecipient;

    @BeforeAll
    static void setUp() throws Exception {
        org.apache.xml.security.Init.init();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        recipient = kpg.generateKeyPair();
        otherRecipient = kpg.generateKeyPair();
    }

    @Test
    void testValidEncryptedKeyDecrypts() throws Exception {
        Document doc = encrypt(XMLCipher.RSA_v1dot5, newAesKey(), recipient);
        assertEquals(SECRET, decrypt(doc).getDocumentElement().getTextContent());
    }

    @Test
    void testCorruptedEncryptedKeyFailsLikeCorruptedData() throws Exception {
        for (String keyTransport : new String[] {XMLCipher.RSA_v1dot5, XMLCipher.RSA_OAEP}) {
            Document corruptKey = encrypt(keyTransport, newAesKey(), recipient);
            corrupt(cipherValues(corruptKey).get(0));
            Document corruptData = encrypt(keyTransport, newAesKey(), recipient);
            corrupt(cipherValues(corruptData).get(1));

            assertEquals(failure(corruptData), failure(corruptKey), keyTransport);
        }
    }

    @Test
    void testWrongLengthKeyFailsLikeCorruptedData() throws Exception {
        // Unwraps without error, but yields a 5-byte key for an algorithm that needs 16 bytes
        SecretKey wrongLength = new SecretKeySpec(new byte[] {1, 2, 3, 4, 5}, "AES");
        Document wrongLengthKey = encrypt(XMLCipher.RSA_v1dot5, wrongLength, newAesKey(), recipient);
        Document corruptData = encrypt(XMLCipher.RSA_v1dot5, newAesKey(), recipient);
        corrupt(cipherValues(corruptData).get(1));

        assertEquals(failure(corruptData), failure(wrongLengthKey));
    }

    @Test
    void testEncryptedKeyForAnotherRecipientIsSkipped() throws Exception {
        // The first EncryptedKey cannot be unwrapped with our key; the second can
        SecretKey contentKey = newAesKey();
        Document doc = encrypt(XMLCipher.RSA_OAEP, contentKey, contentKey, otherRecipient, recipient);
        assertEquals(SECRET, decrypt(doc).getDocumentElement().getTextContent());
    }

    private static SecretKey newAesKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        return kg.generateKey();
    }

    private static Document encrypt(String keyTransport, SecretKey contentKey, KeyPair... recipients) throws Exception {
        return encrypt(keyTransport, contentKey, contentKey, recipients);
    }

    /** Encrypts with contentKey, wrapping wrappedKey (normally the same key) for each recipient. */
    private static Document encrypt(String keyTransport, SecretKey wrappedKey, SecretKey contentKey,
                                    KeyPair... recipients) throws Exception {
        Document doc = parse("<doc><secret>" + SECRET + "</secret></doc>");
        XMLCipher cipher = XMLCipher.getInstance(XMLCipher.AES_128_GCM);
        cipher.init(XMLCipher.ENCRYPT_MODE, contentKey);
        EncryptedData encryptedData = cipher.getEncryptedData();
        KeyInfo keyInfo = new KeyInfo(doc);
        for (KeyPair keyPair : recipients) {
            XMLCipher keyCipher = XMLCipher.getInstance(keyTransport);
            keyCipher.init(XMLCipher.WRAP_MODE, keyPair.getPublic());
            EncryptedKey encryptedKey = keyCipher.encryptKey(doc, wrappedKey);
            keyInfo.add(encryptedKey);
        }
        encryptedData.setKeyInfo(keyInfo);
        return cipher.doFinal(doc, (Element) doc.getDocumentElement().getFirstChild(), false);
    }

    private static Document decrypt(Document doc) throws Exception {
        Element encryptedData = (Element) doc.getElementsByTagNameNS(XENC, "EncryptedData").item(0);
        XMLCipher cipher = XMLCipher.getInstance();
        cipher.init(XMLCipher.DECRYPT_MODE, null);
        cipher.setKEK(recipient.getPrivate());
        return cipher.doFinal(doc, encryptedData);
    }

    /** The exception types and messages of a failed decryption, which is all a sender could observe. */
    private static List<String> failure(Document doc) {
        XMLEncryptionException ex = assertThrows(XMLEncryptionException.class, () -> decrypt(doc));
        List<String> chain = new ArrayList<>();
        for (Throwable t = ex; t != null; t = t.getCause()) {
            chain.add(t.getClass().getName() + ": " + t.getMessage());
        }
        return chain;
    }

    /** CipherValue elements in document order: the EncryptedKeys' first, then the EncryptedData's. */
    private static List<Element> cipherValues(Document doc) {
        List<Element> values = new ArrayList<>();
        for (int i = 0; i < doc.getElementsByTagNameNS(XENC, "CipherValue").getLength(); i++) {
            values.add((Element) doc.getElementsByTagNameNS(XENC, "CipherValue").item(i));
        }
        return values;
    }

    private static void corrupt(Element cipherValue) {
        byte[] bytes = Base64.getMimeDecoder().decode(cipherValue.getTextContent());
        bytes[bytes.length / 2] ^= 0x01;
        cipherValue.setTextContent(Base64.getMimeEncoder().encodeToString(bytes));
    }

    private static Document parse(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }
}
