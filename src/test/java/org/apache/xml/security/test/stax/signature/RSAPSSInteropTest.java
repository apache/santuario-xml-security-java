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
package org.apache.xml.security.test.stax.signature;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.List;

import javax.xml.namespace.QName;
import javax.xml.stream.XMLStreamReader;
import javax.xml.stream.XMLStreamWriter;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import org.apache.xml.security.stax.ext.InboundXMLSec;
import org.apache.xml.security.stax.ext.OutboundXMLSec;
import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.securityToken.SecurityTokenConstants;
import org.apache.xml.security.test.stax.utils.StAX2DOM;
import org.apache.xml.security.test.stax.utils.XmlReaderToWriter;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * RSA-PSS signatures with a digest other than SHA-256. When RSAPSSParams has no
 * MaskGenerationFunction, MGF1 uses the same hash as the digest method (RFC 9231,
 * sections 2.3.9 and 2.3.10), as the DOM code does.
 */
class RSAPSSInteropTest extends AbstractSignatureVerificationTest {

    private static final String RSA_PSS = "http://www.w3.org/2007/05/xmldsig-more#rsa-pss";
    private static final String DIGEST = "http://www.w3.org/2001/04/xmlenc#sha256";
    private static final String C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";

    private static KeyPair rsaKeyPair;

    @BeforeAll
    static void generateKey() throws Exception {
        KeyPairGenerator rsaKpg = KeyPairGenerator.getInstance("RSA");
        rsaKpg.initialize(2048);
        rsaKeyPair = rsaKpg.genKeyPair();
    }

    @Test
    void testDOMSignedSHA384VerifiedWithStAX() throws Exception {
        verifyDOMSigned(new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1));
    }

    @Test
    void testDOMSignedSHA512VerifiedWithStAX() throws Exception {
        verifyDOMSigned(new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1));
    }

    /**
     * The StAX signer writes the MaskGenerationFunction when its hash differs from the digest method.
     */
    @Test
    void testStAXSignedDifferentMGFHashVerifiedWithStAX() throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.addAction(XMLSecurityConstants.SIGNATURE);
        properties.setSignatureKeyIdentifier(SecurityTokenConstants.KeyIdentifier_KeyValue);
        properties.setSignatureAlgorithm(RSA_PSS);
        properties.setAlgorithmParameterSpec(
            new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA256, 48, 1));
        properties.setSignatureKey(rsaKeyPair.getPrivate());
        properties.setSignatureVerificationKey(rsaKeyPair.getPublic());
        properties.addSignaturePart(new SecurePart(new QName("urn:example:po", "PaymentInfo"),
            SecurePart.Modifier.Element, new String[]{C14N}, DIGEST));

        OutboundXMLSec outboundXMLSec = XMLSec.getOutboundXMLSec(properties);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (InputStream source = getClass().getClassLoader().getResourceAsStream(
                "ie/baltimore/merlin-examples/merlin-xmlenc-five/plaintext.xml")) {
            XMLStreamWriter writer = outboundXMLSec.processOutMessage(baos, StandardCharsets.UTF_8.name());
            XmlReaderToWriter.writeAll(xmlInputFactory.createXMLStreamReader(source), writer);
            writer.close();
        }

        Document document;
        try (InputStream is = new ByteArrayInputStream(baos.toByteArray())) {
            document = XMLUtils.read(is, false);
        }
        Element mgf = (Element) document.getElementsByTagNameNS(
            "http://www.w3.org/2007/05/xmldsig-more#", "MaskGenerationFunction").item(0);
        Element mgfDigestMethod = (Element) mgf.getElementsByTagNameNS(
            "http://www.w3.org/2000/09/xmldsig#", "DigestMethod").item(0);
        assertEquals("http://www.w3.org/2001/04/xmlenc#sha256", mgfDigestMethod.getAttribute("Algorithm"));

        verifyUsingStAX(baos.toByteArray());
    }

    private void verifyDOMSigned(PSSParameterSpec spec) throws Exception {
        Document document = XMLUtils.readResource("ie/baltimore/merlin-examples/merlin-xmlenc-five/plaintext.xml",
            getClass().getClassLoader(), false);
        signUsingDOM(RSA_PSS, document, Arrays.asList("PaymentInfo"), rsaKeyPair.getPrivate(),
            C14N, C14N, DIGEST, null, null, spec);

        javax.xml.transform.Transformer transformer = transformerFactory.newTransformer();
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        transformer.transform(new DOMSource(document), new StreamResult(baos));
        verifyUsingStAX(baos.toByteArray());
    }

    private void verifyUsingStAX(byte[] signedDocument) throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setSignatureVerificationKey(rsaKeyPair.getPublic());
        InboundXMLSec inboundXMLSec = XMLSec.getInboundWSSec(properties);
        try (InputStream is = new ByteArrayInputStream(signedDocument)) {
            XMLStreamReader xmlStreamReader = xmlInputFactory.createXMLStreamReader(is);
            XMLStreamReader securityStreamReader = inboundXMLSec.processInMessage(xmlStreamReader);
            StAX2DOM.readDoc(securityStreamReader);
        }
    }
}
