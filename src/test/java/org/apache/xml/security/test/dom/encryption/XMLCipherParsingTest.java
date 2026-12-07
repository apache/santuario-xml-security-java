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

import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.xml.security.encryption.CipherData;
import org.apache.xml.security.encryption.EncryptedData;
import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.encryption.XMLCipherInput;
import org.apache.xml.security.encryption.XMLEncryptionException;
import org.apache.xml.security.utils.EncryptionConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * XMLCipher must read each part of an EncryptedData or EncryptedKey from that structure itself,
 * not from a structure nested in it, and must report malformed (untrusted) input as an
 * XMLEncryptionException.
 */
class XMLCipherParsingTest {

    private static final String NS = " xmlns:xenc=\"" + EncryptionConstants.EncryptionSpecNS + "\""
        + " xmlns:xenc11=\"" + EncryptionConstants.EncryptionSpec11NS + "\""
        + " xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"";

    /** An EncryptedKey with an EncryptionMethod and EncryptionProperties, to nest in a KeyInfo. */
    private static final String NESTED_ENCRYPTED_KEY =
        "<ds:KeyInfo><xenc:EncryptedKey>"
        + "<xenc:EncryptionMethod Algorithm=\"" + XMLCipher.RSA_OAEP + "\"/>"
        + "<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>"
        + "<xenc:EncryptionProperties><xenc:EncryptionProperty Target=\"#nested\"/></xenc:EncryptionProperties>"
        + "<xenc:ReferenceList><xenc:DataReference URI=\"#nested\"/></xenc:ReferenceList>"
        + "<xenc:CarriedKeyName>nested</xenc:CarriedKeyName>"
        + "</xenc:EncryptedKey></ds:KeyInfo>";

    @BeforeAll
    static void setUp() {
        org.apache.xml.security.Init.init();
    }

    @Test
    void testEncryptedDataDoesNotReadNestedEncryptedKey() throws Exception {
        Document doc = parse("<xenc:EncryptedData" + NS + ">" + NESTED_ENCRYPTED_KEY
            + "<xenc:CipherData><xenc:CipherValue>BBBB</xenc:CipherValue></xenc:CipherData>"
            + "</xenc:EncryptedData>");
        XMLCipher cipher = XMLCipher.getInstance();
        cipher.init(XMLCipher.DECRYPT_MODE, null);
        EncryptedData encryptedData = cipher.loadEncryptedData(doc, doc.getDocumentElement());

        assertNull(encryptedData.getEncryptionMethod());
        assertNull(encryptedData.getEncryptionProperties());
        assertEquals("BBBB", encryptedData.getCipherData().getCipherValue().getValue());
    }

    @Test
    void testEncryptedKeyDoesNotReadNestedEncryptedKey() throws Exception {
        Document doc = parse("<xenc:EncryptedKey" + NS + ">" + NESTED_ENCRYPTED_KEY
            + "<xenc:CipherData><xenc:CipherValue>BBBB</xenc:CipherValue></xenc:CipherData>"
            + "</xenc:EncryptedKey>");
        XMLCipher cipher = XMLCipher.getInstance();
        cipher.init(XMLCipher.UNWRAP_MODE, null);
        EncryptedKey encryptedKey = cipher.loadEncryptedKey(doc, doc.getDocumentElement());

        assertNull(encryptedKey.getEncryptionMethod());
        assertNull(encryptedKey.getEncryptionProperties());
        assertNull(encryptedKey.getReferenceList());
        assertNull(encryptedKey.getCarriedName());
        assertEquals("BBBB", encryptedKey.getCipherData().getCipherValue().getValue());
    }

    @Test
    void testMissingCipherData() throws Exception {
        Document doc = parse("<xenc:EncryptedData" + NS + ">" + NESTED_ENCRYPTED_KEY + "</xenc:EncryptedData>");
        XMLCipher cipher = XMLCipher.getInstance();
        cipher.init(XMLCipher.DECRYPT_MODE, null);
        assertThrows(XMLEncryptionException.class, () -> cipher.loadEncryptedData(doc, doc.getDocumentElement()));
    }

    @Test
    void testMGFReadForRSAOAEP11WhateverTheCipherAlgorithm() throws Exception {
        Document doc = parse("<xenc:EncryptedKey" + NS + ">"
            + "<xenc:EncryptionMethod Algorithm=\"" + XMLCipher.RSA_OAEP_11 + "\">"
            + "<xenc11:MGF Algorithm=\"" + EncryptionConstants.MGF1_SHA256 + "\"/>"
            + "</xenc:EncryptionMethod>"
            + "<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>"
            + "</xenc:EncryptedKey>");
        // The cipher's own algorithm (rsa-oaep-mgf1p, which has no MGF element) must not matter
        XMLCipher cipher = XMLCipher.getInstance(XMLCipher.RSA_OAEP);
        cipher.init(XMLCipher.UNWRAP_MODE, null);
        EncryptedKey encryptedKey = cipher.loadEncryptedKey(doc, doc.getDocumentElement());

        assertEquals(EncryptionConstants.MGF1_SHA256, encryptedKey.getEncryptionMethod().getMGFAlgorithm());
    }

    @Test
    void testMalformedBase64CipherValue() throws Exception {
        XMLCipher cipher = XMLCipher.getInstance();
        CipherData cipherData = cipher.createCipherData(CipherData.VALUE_TYPE);
        cipherData.setCipherValue(cipher.createCipherValue("not*base64"));
        XMLCipherInput input = new XMLCipherInput(cipherData);
        assertThrows(XMLEncryptionException.class, input::getBytes);
    }

    private static Document parse(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }
}
