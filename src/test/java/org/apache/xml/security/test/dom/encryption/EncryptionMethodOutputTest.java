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
import java.security.spec.MGF1ParameterSpec;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.xml.security.algorithms.MessageDigestAlgorithm;
import org.apache.xml.security.encryption.EncryptedData;
import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.EncryptionMethod;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.utils.EncryptionConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * The EncryptionMethod that XMLCipher writes must describe what was used.
 */
class EncryptionMethodOutputTest {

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
    void testKeySizeWrittenAsElement() throws Exception {
        Document doc = newDocument();
        XMLCipher cipher = XMLCipher.getInstance(XMLCipher.AES_128);
        EncryptedData encryptedData = cipher.createEncryptedData(1, "AAAA");
        EncryptionMethod encryptionMethod = cipher.createEncryptionMethod(XMLCipher.AES_128);
        encryptionMethod.setKeySize(128);
        encryptedData.setEncryptionMethod(encryptionMethod);
        Element element = cipher.martial(doc, encryptedData);

        Element method = (Element) element.getElementsByTagNameNS(
            EncryptionConstants.EncryptionSpecNS, EncryptionConstants._TAG_ENCRYPTIONMETHOD).item(0);
        Node keySize = method.getFirstChild();
        assertEquals(Node.ELEMENT_NODE, keySize.getNodeType());
        assertEquals(EncryptionConstants._TAG_KEYSIZE, keySize.getLocalName());
        assertEquals("128", keySize.getTextContent());
        assertNull(keySize.getNextSibling());

        // and it is read back
        XMLCipher reader = XMLCipher.getInstance();
        reader.init(XMLCipher.DECRYPT_MODE, null);
        assertEquals(128, reader.loadEncryptedData(doc, element).getEncryptionMethod().getKeySize());
    }

    @ParameterizedTest
    @CsvSource({
        // OAEP digest, the XMLCipher's digest algorithm (empty for none), expected DigestMethod (empty for none)
        "SHA-256, , " + MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256,
        "SHA256, , " + MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256,
        "SHA-256, " + MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1 + ", " + MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256,
        "SHA-512, " + MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA512 + ", " + MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA512,
        "SHA-1, , ",
        "SHA-1, " + MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1 + ", " + MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1,
    })
    void testOAEPDigestFromParameterSpec(String oaepDigest, String cipherDigest, String expectedDigestMethod)
            throws Exception {
        Document doc = newDocument();
        XMLCipher wrapCipher = XMLCipher.getInstance(XMLCipher.RSA_OAEP_11, null, cipherDigest);
        wrapCipher.init(XMLCipher.WRAP_MODE, keyPair.getPublic());
        OAEPParameterSpec spec = new OAEPParameterSpec(
            oaepDigest, "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
        EncryptedKey encryptedKey = wrapCipher.encryptKey(doc, contentKey, spec, null);
        assertEquals(expectedDigestMethod, encryptedKey.getEncryptionMethod().getDigestAlgorithm());

        // The EncryptedKey as written can be decrypted
        Element element = wrapCipher.martial(doc, encryptedKey);
        XMLCipher unwrapCipher = XMLCipher.getInstance();
        unwrapCipher.init(XMLCipher.UNWRAP_MODE, keyPair.getPrivate());
        Key unwrapped = unwrapCipher.decryptKey(unwrapCipher.loadEncryptedKey(doc, element), XMLCipher.AES_128);
        assertArrayEquals(contentKey.getEncoded(), unwrapped.getEncoded());
    }

    private static Document newDocument() throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder().parse(new ByteArrayInputStream("<doc/>".getBytes(StandardCharsets.UTF_8)));
    }
}
