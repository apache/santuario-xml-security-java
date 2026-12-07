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
import org.apache.xml.security.encryption.keys.content.AgreementMethodImpl;
import org.apache.xml.security.utils.EncryptionConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * An AgreementMethod read from XML must support the same operations as one built from scratch.
 */
class AgreementMethodImplTest {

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
}
