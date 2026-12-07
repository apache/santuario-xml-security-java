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
import java.util.Iterator;

import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.xml.security.encryption.AgreementMethod;
import org.apache.xml.security.encryption.keys.RecipientKeyInfo;
import org.apache.xml.security.encryption.keys.content.AgreementMethodImpl;
import org.apache.xml.security.utils.EncryptionConstants;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * An AgreementMethod read from XML must support the same operations as one built from scratch.
 */
class AgreementMethodImplTest {

    private static final String XENC = EncryptionConstants.EncryptionSpecNS;
    private static final byte[] NONCE = {1, 2, 3, 4, 5, 6, 7, 8};

    @BeforeAll
    static void setUp() {
        org.apache.xml.security.Init.init();
    }

    @Test
    void testAgreementMethodInformationOfParsedElement() throws Exception {
        String xml = "<xenc:AgreementMethod xmlns:xenc=\"" + EncryptionConstants.EncryptionSpecNS
            + "\" Algorithm=\"" + EncryptionConstants.ALGO_ID_KEYAGREEMENT_ECDH_ES + "\"/>";
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));

        AgreementMethod agreementMethod = new AgreementMethodImpl(doc.getDocumentElement());
        assertEquals(EncryptionConstants.ALGO_ID_KEYAGREEMENT_ECDH_ES, agreementMethod.getAlgorithm());
        assertFalse(agreementMethod.getAgreementMethodInformation().hasNext());

        Element info = doc.createElementNS("urn:example", "ex:Info");
        agreementMethod.addAgreementMethodInformation(info);
        assertSame(info, agreementMethod.getAgreementMethodInformation().next());
        agreementMethod.removeAgreementMethodInformation(info);
        assertFalse(agreementMethod.getAgreementMethodInformation().hasNext());
    }

    @Test
    void testParsedKANonceAndInformation() throws Exception {
        Document doc = parse("<xenc:AgreementMethod xmlns:xenc=\"" + XENC + "\""
            + " xmlns:xenc11=\"" + EncryptionConstants.EncryptionSpec11NS + "\" xmlns:ex=\"urn:example\""
            + " Algorithm=\"" + EncryptionConstants.ALGO_ID_KEYAGREEMENT_ECDH_ES + "\">"
            + "<xenc:KA-Nonce>" + XMLUtils.encodeToString(NONCE) + "</xenc:KA-Nonce>"
            + "<xenc11:KeyDerivationMethod Algorithm=\"" + EncryptionConstants.ALGO_ID_KEYDERIVATION_CONCATKDF + "\"/>"
            + "<ex:Info/>"
            + "<xenc:OriginatorKeyInfo/>"
            + "</xenc:AgreementMethod>");
        AgreementMethod agreementMethod = new AgreementMethodImpl(doc.getDocumentElement());

        assertArrayEquals(NONCE, agreementMethod.getKANonce());
        // The KeyDerivationMethod has its own accessor, and xenc elements are not ##other
        Iterator<Element> information = agreementMethod.getAgreementMethodInformation();
        assertEquals("Info", information.next().getLocalName());
        assertFalse(information.hasNext());
    }

    @Test
    void testKANonceWrittenFirstAndRoundTrips() throws Exception {
        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
        AgreementMethodImpl agreementMethod =
            new AgreementMethodImpl(doc, EncryptionConstants.ALGO_ID_KEYAGREEMENT_ECDH_ES);
        agreementMethod.setRecipientKeyInfo(new RecipientKeyInfo(doc));
        doc.appendChild(agreementMethod.getElement());
        assertNull(agreementMethod.getKANonce());

        agreementMethod.setKANonce(new byte[] {9});
        agreementMethod.setKANonce(NONCE);
        Element first = firstChildElement(agreementMethod.getElement());
        assertEquals(XENC, first.getNamespaceURI());
        assertEquals(EncryptionConstants._TAG_KA_NONCE, first.getLocalName());
        assertEquals(1, agreementMethod.getElement().getElementsByTagNameNS(XENC, "KA-Nonce").getLength());

        // Read back from the serialized form
        ByteArrayOutputStream serialized = new ByteArrayOutputStream();
        XMLUtils.outputDOM(agreementMethod.getElement(), serialized);
        Document reparsed = parse(serialized.toString(StandardCharsets.UTF_8.name()));
        assertArrayEquals(NONCE, new AgreementMethodImpl(reparsed.getDocumentElement()).getKANonce());

        agreementMethod.setKANonce(null);
        assertNull(agreementMethod.getKANonce());
        assertEquals(0, agreementMethod.getElement().getElementsByTagNameNS(XENC, "KA-Nonce").getLength());
    }

    @Test
    void testInformationWrittenBeforeKeyInfos() throws Exception {
        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
        AgreementMethodImpl agreementMethod =
            new AgreementMethodImpl(doc, EncryptionConstants.ALGO_ID_KEYAGREEMENT_ECDH_ES);
        RecipientKeyInfo recipientKeyInfo = new RecipientKeyInfo(doc);
        agreementMethod.setRecipientKeyInfo(recipientKeyInfo);

        Element info = doc.createElementNS("urn:example", "ex:Info");
        agreementMethod.addAgreementMethodInformation(info);
        assertSame(info, firstChildElement(agreementMethod.getElement()));
        assertSame(recipientKeyInfo.getElement(), nextElement(info));

        assertThrows(IllegalArgumentException.class, () -> agreementMethod.addAgreementMethodInformation(
            doc.createElementNS(XENC, "xenc:KA-Nonce")));
    }

    private static Element firstChildElement(Element parent) {
        Node child = parent.getFirstChild();
        while (child != null && child.getNodeType() != Node.ELEMENT_NODE) {
            child = child.getNextSibling();
        }
        return (Element) child;
    }

    private static Element nextElement(Element element) {
        Node next = element.getNextSibling();
        while (next != null && next.getNodeType() != Node.ELEMENT_NODE) {
            next = next.getNextSibling();
        }
        return (Element) next;
    }

    private static Document parse(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }
}
