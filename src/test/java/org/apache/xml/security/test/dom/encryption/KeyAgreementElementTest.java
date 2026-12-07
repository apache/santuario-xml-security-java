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

import org.apache.xml.security.encryption.AgreementMethod;
import org.apache.xml.security.encryption.keys.KeyInfoEnc;
import org.apache.xml.security.encryption.keys.content.AgreementMethodImpl;
import org.apache.xml.security.encryption.keys.content.derivedKey.KeyDerivationMethodImpl;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.ElementProxy;
import org.apache.xml.security.utils.EncryptionConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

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

    private static Element parse(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder()
            .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8))).getDocumentElement();
    }
}
