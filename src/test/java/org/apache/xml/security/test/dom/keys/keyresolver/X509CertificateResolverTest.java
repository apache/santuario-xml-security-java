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
package org.apache.xml.security.test.dom.keys.keyresolver;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Base64;

import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.test.XmlSecTestEnvironment;
import org.apache.xml.security.utils.Constants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * The X509CertificateResolver must not recurse once per level of X509Data nesting in an
 * (untrusted) KeyInfo: the schema does not allow an X509Data inside an X509Data, and deep nesting
 * would otherwise overflow the stack.
 */
class X509CertificateResolverTest {

    private static final String DS = Constants.SignatureSpecNS;
    /** Deep enough to overflow a default thread stack if each level cost a recursive call. */
    private static final int DEEP_NESTING = 100_000;

    private static X509Certificate certificate;
    private static String certificateBase64;

    @BeforeAll
    static void setUp() throws Exception {
        org.apache.xml.security.Init.init();
        KeyStore keyStore = XmlSecTestEnvironment.getTestKeyStore();
        certificate = (X509Certificate) keyStore.getCertificate(keyStore.aliases().nextElement());
        certificateBase64 = Base64.getMimeEncoder().encodeToString(certificate.getEncoded());
    }

    @Test
    void testCertificateInX509DataResolved() throws Exception {
        KeyInfo keyInfo = keyInfo("<ds:X509Data><ds:X509Certificate>" + certificateBase64
            + "</ds:X509Certificate></ds:X509Data>");
        assertEquals(certificate, keyInfo.getX509Certificate());
        assertEquals(certificate.getPublicKey(), keyInfo.getPublicKey());
    }

    @Test
    void testNestedX509DataNotResolved() throws Exception {
        KeyInfo keyInfo = keyInfo("<ds:X509Data><ds:X509Data><ds:X509Certificate>" + certificateBase64
            + "</ds:X509Certificate></ds:X509Data></ds:X509Data>");
        assertNull(keyInfo.getX509Certificate());
        assertNull(keyInfo.getPublicKey());
    }

    @Test
    void testDeeplyNestedX509DataDoesNotOverflowStack() throws Exception {
        String open = "<ds:X509Data>".repeat(DEEP_NESTING);
        String close = "</ds:X509Data>".repeat(DEEP_NESTING);
        KeyInfo keyInfo = keyInfo(open + "<ds:X509Certificate>" + certificateBase64 + "</ds:X509Certificate>" + close);
        assertNull(keyInfo.getX509Certificate());
        assertNull(keyInfo.getPublicKey());
    }

    private static KeyInfo keyInfo(String content) throws Exception {
        String xml = "<ds:KeyInfo xmlns:ds=\"" + DS + "\">" + content + "</ds:KeyInfo>";
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        // Lift the JDK parser's element depth limit (100 by default from JDK 25) so the deeply
        // nested input reaches the resolver
        dbf.setAttribute("http://www.oracle.com/xml/jaxp/properties/maxElementDepth", 0);
        Document doc = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        KeyInfo keyInfo = new KeyInfo(doc.getDocumentElement(), "");
        keyInfo.setSecureValidation(true);
        return keyInfo;
    }
}
