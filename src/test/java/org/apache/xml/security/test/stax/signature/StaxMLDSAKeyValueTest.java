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
import java.io.InputStream;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.xml.crypto.dom.DOMStructure;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.namespace.QName;

import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.securityToken.SecurityTokenConstants;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Tests that ML-DSA StAX signing with the {@code KeyValue} key identifier emits a
 * {@code dsig11:DEREncodedKeyValue} carrying the DER SubjectPublicKeyInfo. ML-DSA (and other
 * key types without a structured KeyValue form) have no RSA/DSA/EC-style KeyValue child, so the
 * DER encoding is the way to carry the key inline. XML Signature 1.1 places it directly under
 * {@code dsig:KeyInfo}; the tests check that the DOM and JSR-105 APIs both resolve it there.
 */
class StaxMLDSAKeyValueTest extends AbstractSignatureCreationTest {

    private static final String NS_DSIG11 = "http://www.w3.org/2009/xmldsig11#";
    private static final Map<String, KeyPair> keyPairs = new HashMap<>();

    @BeforeAll
    static void generateKeys() throws Exception {
        if (!isBcInstalled()) {
            return;
        }
        try {
            for (String alg : new String[]{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance(alg, "BC");
                keyPairs.put(alg, kpg.generateKeyPair());
            }
        } catch (Exception e) {
            // ML-DSA not available with this BC version
        }
    }

    @ParameterizedTest
    @CsvSource({
        "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44,ML-DSA-44",
        "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65,ML-DSA-65",
        "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87,ML-DSA-87"
    })
    void testKeyValueEmitsDerEncodedKeyValue(String sigAlgorithm, String jcaAlgorithm) throws Exception {
        Assumptions.assumeTrue(isBcInstalled() && keyPairs.containsKey(jcaAlgorithm),
            "ML-DSA requires BouncyCastle 1.81+");

        KeyPair kp = keyPairs.get(jcaAlgorithm);
        Document document = signWithKeyValue(sigAlgorithm, kp);

        // The key must be a DEREncodedKeyValue directly under KeyInfo, with no KeyValue wrapper.
        Assertions.assertEquals(0,
            document.getElementsByTagNameNS(Constants.SignatureSpecNS, "KeyValue").getLength(),
            "ML-DSA keys must not be wrapped in a dsig:KeyValue");
        NodeList der = document.getElementsByTagNameNS(NS_DSIG11, "DEREncodedKeyValue");
        Assertions.assertEquals(1, der.getLength(), "Expected exactly one DEREncodedKeyValue");
        Element derElement = (Element) der.item(0);
        Assertions.assertEquals(Constants.SignatureSpecNS, derElement.getParentNode().getNamespaceURI());
        Assertions.assertEquals("KeyInfo", derElement.getParentNode().getLocalName());

        // The DER content must decode back to the signer's public key.
        byte[] encoded = Base64.getMimeDecoder().decode(derElement.getTextContent());
        KeyFactory kf = KeyFactory.getInstance(jcaAlgorithm, "BC");
        PublicKey recovered = kf.generatePublic(new X509EncodedKeySpec(encoded));
        Assertions.assertArrayEquals(kp.getPublic().getEncoded(), recovered.getEncoded(),
            "DEREncodedKeyValue must round-trip to the signer's public key");

        // Register the signed element's Id so the same-document Reference resolves on the re-parsed DOM.
        NodeList signed = document.getElementsByTagNameNS("urn:example:po", "PaymentInfo");
        for (int i = 0; i < signed.getLength(); i++) {
            Element e = (Element) signed.item(i);
            if (e.hasAttributeNS(null, "Id")) {
                e.setIdAttributeNS(null, "Id", true);
            }
        }
        Element sigElement = (Element) document.getElementsByTagNameNS(
            Constants.SignatureSpecNS, "Signature").item(0);

        // The native DOM API must resolve the key from KeyInfo and verify with it.
        XMLSignature signature = new XMLSignature(sigElement, "");
        PublicKey resolved = signature.getKeyInfo().getPublicKey();
        Assertions.assertNotNull(resolved, "KeyInfo.getPublicKey() must resolve the DEREncodedKeyValue");
        Assertions.assertArrayEquals(kp.getPublic().getEncoded(), resolved.getEncoded());
        Assertions.assertTrue(signature.checkSignatureValue(resolved),
            "Signature must verify under the key resolved from KeyInfo");

        // JSR-105 has no DEREncodedKeyValue type: it must expose the element to the caller's
        // KeySelector as a generic DOMStructure (rather than as an undecodable KeyValue).
        javax.xml.crypto.dsig.keyinfo.KeyInfo jsrKeyInfo =
            XMLSignatureFactory.getInstance("DOM").getKeyInfoFactory()
                .unmarshalKeyInfo(new DOMStructure(derElement.getParentNode()));
        List<?> content = jsrKeyInfo.getContent();
        Assertions.assertEquals(1, content.size());
        Assertions.assertInstanceOf(DOMStructure.class, content.get(0));
        Assertions.assertSame(derElement, ((DOMStructure) content.get(0)).getNode());
    }

    private Document signWithKeyValue(String sigAlgorithm, KeyPair kp) throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        List<XMLSecurityConstants.Action> actions = new ArrayList<>();
        actions.add(XMLSecurityConstants.SIGNATURE);
        properties.setActions(actions);
        properties.setSignatureKeyIdentifier(SecurityTokenConstants.KeyIdentifier_KeyValue);
        properties.setSignatureAlgorithm(sigAlgorithm);
        properties.setSignatureKey(kp.getPrivate());
        properties.setSignatureVerificationKey(kp.getPublic());

        SecurePart securePart = new SecurePart(
            new QName("urn:example:po", "PaymentInfo"),
            SecurePart.Modifier.Content,
            new String[]{"http://www.w3.org/2001/10/xml-exc-c14n#"},
            "http://www.w3.org/2001/04/xmlenc#sha256");
        properties.addSignaturePart(securePart);

        byte[] output = process("ie/baltimore/merlin-examples/merlin-xmlenc-five/plaintext.xml", properties, null);
        try (InputStream is = new ByteArrayInputStream(output)) {
            return XMLUtils.read(is, false);
        }
    }
}
