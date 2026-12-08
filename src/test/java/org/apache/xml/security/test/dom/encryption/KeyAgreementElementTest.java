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

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.xml.security.encryption.AgreementMethod;
import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.encryption.keys.KeyInfoEnc;
import org.apache.xml.security.encryption.keys.content.AgreementMethodImpl;
import org.apache.xml.security.encryption.keys.content.derivedKey.HKDFParamsImpl;
import org.apache.xml.security.encryption.keys.content.derivedKey.KeyDerivationMethodImpl;
import org.apache.xml.security.encryption.params.HKDFParams;
import org.apache.xml.security.encryption.params.KeyAgreementParameters;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.ElementProxy;
import org.apache.xml.security.utils.EncryptionConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Attributes and base URIs of the XML Encryption 1.1 key agreement elements.
 */
class KeyAgreementElementTest {

    private static final String BASE_URI = "http://example.org/messages/";

    @BeforeAll
    static void setUp() {
        org.apache.xml.security.Init.init();
    }

    @Test
    void testKeyDerivationAlgorithmIsNotAnId() throws Exception {
        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
        KeyDerivationMethodImpl keyDerivationMethod = new KeyDerivationMethodImpl(doc);
        keyDerivationMethod.setAlgorithm(EncryptionConstants.ALGO_ID_KEYDERIVATION_CONCATKDF);
        doc.appendChild(keyDerivationMethod.getElement());

        assertEquals(EncryptionConstants.ALGO_ID_KEYDERIVATION_CONCATKDF, keyDerivationMethod.getAlgorithm());
        assertFalse(keyDerivationMethod.getElement()
            .getAttributeNodeNS(null, EncryptionConstants._ATT_ALGORITHM).isId());
        assertNull(doc.getElementById(EncryptionConstants.ALGO_ID_KEYDERIVATION_CONCATKDF));
    }

    @Test
    void testBaseURIPassedToKeyAgreementElements() throws Exception {
        Element keyInfoElement = parse("<ds:KeyInfo xmlns:ds=\"" + Constants.SignatureSpecNS + "\""
            + " xmlns:xenc=\"" + EncryptionConstants.EncryptionSpecNS + "\""
            + " xmlns:xenc11=\"" + EncryptionConstants.EncryptionSpec11NS + "\""
            + " xmlns:dsig-more=\"" + Constants.XML_DSIG_NS_MORE_21_04 + "\">"
            + "<xenc:AgreementMethod Algorithm=\"" + EncryptionConstants.ALGO_ID_KEYAGREEMENT_ECDH_ES + "\">"
            + "<xenc11:KeyDerivationMethod Algorithm=\"" + EncryptionConstants.ALGO_ID_KEYDERIVATION_HKDF + "\">"
            + "<dsig-more:HKDFParams/>"
            + "</xenc11:KeyDerivationMethod>"
            + "</xenc:AgreementMethod></ds:KeyInfo>");

        AgreementMethod agreementMethod = new KeyInfoEnc(keyInfoElement, BASE_URI).itemAgreementMethod(0);
        assertEquals(BASE_URI, ((ElementProxy) agreementMethod).getBaseURI());
        ElementProxy keyDerivationMethod = (ElementProxy) agreementMethod.getKeyDerivationMethod();
        assertEquals(BASE_URI, keyDerivationMethod.getBaseURI());
        assertEquals(BASE_URI,
            ((ElementProxy) agreementMethod.getKeyDerivationMethod().getKDFParams()).getBaseURI());

        // No base URI given: none, rather than the XML Encryption namespace
        Element agreementMethodElement = (Element) keyInfoElement.getFirstChild();
        assertNull(new AgreementMethodImpl(agreementMethodElement).getBaseURI());
    }

    @Test
    void testHKDFParamsPRFRoundTrip() throws Exception {
        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
        HKDFParamsImpl hkdfParams = new HKDFParamsImpl(doc);
        hkdfParams.setPRFAlgorithm(XMLSignature.ALGO_ID_MAC_HMAC_SHA512);
        assertEquals(XMLSignature.ALGO_ID_MAC_HMAC_SHA512, hkdfParams.getPRFAlgorithm());

        // Parsed: the PRF is in the RFC 9231 namespace, like the other HKDFParams children
        Element hkdfParamsElement = parse("<dsig-more:HKDFParams"
            + " xmlns:dsig-more=\"" + Constants.XML_DSIG_NS_MORE_21_04 + "\">"
            + "<dsig-more:PRF Algorithm=\"" + XMLSignature.ALGO_ID_MAC_HMAC_SHA384 + "\"/>"
            + "</dsig-more:HKDFParams>");
        assertEquals(XMLSignature.ALGO_ID_MAC_HMAC_SHA384,
            new HKDFParamsImpl(hkdfParamsElement, BASE_URI).getPRFAlgorithm());
    }

    /**
     * An EncryptedKey wrapped with a key derived by HKDF with a PRF other than the default
     * HMAC-SHA256 must unwrap: the recipient must derive the key with the PRF the document names.
     */
    @Test
    void testKeyAgreementWithHKDFNonDefaultPRF() throws Exception {
        KeyPair recipientKeyPair = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
        keyGenerator.init(128);
        SecretKey dataKey = keyGenerator.generateKey();

        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
        XMLCipher wrapCipher = XMLCipher.getInstance(XMLCipher.AES_128_KeyWrap);
        wrapCipher.init(XMLCipher.WRAP_MODE, recipientKeyPair.getPublic());
        HKDFParams hkdfParams = HKDFParams.createBuilder(128, XMLSignature.ALGO_ID_MAC_HMAC_SHA512)
            .salt(new byte[] {1, 2, 3, 4, 5, 6, 7, 8})
            .info("info".getBytes(StandardCharsets.UTF_8))
            .build();
        KeyAgreementParameters keyAgreementParameters = new KeyAgreementParameters(
            KeyAgreementParameters.ActorType.ORIGINATOR, EncryptionConstants.ALGO_ID_KEYAGREEMENT_X25519, hkdfParams);
        EncryptedKey encryptedKey = wrapCipher.encryptKey(doc, dataKey, keyAgreementParameters, null);
        Element encryptedKeyElement = wrapCipher.martial(encryptedKey);
        doc.appendChild(encryptedKeyElement);

        XMLCipher unwrapCipher = XMLCipher.getInstance();
        unwrapCipher.init(XMLCipher.UNWRAP_MODE, recipientKeyPair.getPrivate());
        EncryptedKey loadedKey = unwrapCipher.loadEncryptedKey(doc, encryptedKeyElement);
        Key unwrappedKey = unwrapCipher.decryptKey(loadedKey, XMLCipher.AES_128);
        assertArrayEquals(dataKey.getEncoded(), unwrappedKey.getEncoded());
    }

    private static Element parse(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder()
            .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8))).getDocumentElement();
    }
}
