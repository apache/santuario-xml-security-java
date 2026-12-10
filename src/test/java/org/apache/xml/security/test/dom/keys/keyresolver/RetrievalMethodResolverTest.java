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

import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;

import org.apache.jcp.xml.dsig.internal.dom.XMLDSigRI;
import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.keys.content.keyvalues.RSAKeyValue;
import org.apache.xml.security.keys.keyresolver.KeyResolverException;
import org.apache.xml.security.test.dom.TestUtils;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.apache.xml.security.test.XmlSecTestEnvironment.resolveFile;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;


/**
 * Some tests on attacks against the RetrievalMethodResolver.
 */
public class RetrievalMethodResolverTest {

    public RetrievalMethodResolverTest() {
        org.apache.xml.security.Init.init();
        Security.insertProviderAt(new XMLDSigRI(), 1);
    }

    @Test
    public void testReferenceToSameRetrievalMethod() throws Exception {
        String filename = "src/test/resources/org/apache/xml/security/keyresolver/retrievalmethod1.xml";
        Document doc = XMLUtils.read(resolveFile(filename), false);
        KeyInfo keyInfo = new KeyInfo(doc.getDocumentElement(), null);

        // Check neither of these give a StackOverflowError.
        keyInfo.getPublicKey();
        keyInfo.getX509Certificate();
    }

    @Test
    public void testLoopBetweenRetrievalMethods() throws Exception {
        String filename = "src/test/resources/org/apache/xml/security/keyresolver/retrievalmethod2.xml";
        Document doc = XMLUtils.read(resolveFile(filename), false);
        KeyInfo keyInfo = new KeyInfo(doc.getDocumentElement(), null);

        // Check neither of these give a StackOverflowError.
        keyInfo.getPublicKey();
        keyInfo.getX509Certificate();
    }

    private static final String EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";

    /**
     * Builds a KeyInfo holding {@code retrievalMethods} RetrievalMethod elements, each with
     * {@code transforms} Exclusive C14N transforms, all pointing at an RSAKeyValue that lies
     * outside the KeyInfo, so the key can only be found by dereferencing a RetrievalMethod.
     */
    private static KeyInfo keyInfoWithRetrievalMethods(
        PublicKey key, int retrievalMethods, int transforms, boolean secureValidation
    ) throws Exception {
        Document doc = TestUtils.newDocument();
        Element root = doc.createElementNS(null, "root");
        doc.appendChild(root);
        root.setAttributeNS(Constants.NamespaceSpecNS, "xmlns:ds", Constants.SignatureSpecNS);

        Element keyInfoElement = doc.createElementNS(Constants.SignatureSpecNS, "ds:KeyInfo");
        root.appendChild(keyInfoElement);

        Element keyValue = new RSAKeyValue(doc, key).getElement();
        keyValue.setAttributeNS(null, "Id", "kv");
        keyValue.setIdAttributeNS(null, "Id", true);
        root.appendChild(keyValue);

        for (int i = 0; i < retrievalMethods; i++) {
            Element rm = doc.createElementNS(Constants.SignatureSpecNS, "ds:RetrievalMethod");
            rm.setAttributeNS(null, "URI", "#kv");
            rm.setAttributeNS(null, "Type", Constants.SignatureSpecNS + "RSAKeyValue");
            if (transforms > 0) {
                Element ts = doc.createElementNS(Constants.SignatureSpecNS, "ds:Transforms");
                for (int t = 0; t < transforms; t++) {
                    Element te = doc.createElementNS(Constants.SignatureSpecNS, "ds:Transform");
                    te.setAttributeNS(null, "Algorithm", EXC_C14N);
                    ts.appendChild(te);
                }
                rm.appendChild(ts);
            }
            keyInfoElement.appendChild(rm);
        }

        KeyInfo keyInfo = new KeyInfo(keyInfoElement, null);
        keyInfo.setSecureValidation(secureValidation);
        return keyInfo;
    }

    private static PublicKey newRsaKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair().getPublic();
    }

    @Test
    void testRetrievalMethodTransformCountIsBounded() throws Exception {
        PublicKey key = newRsaKey();

        // At the limit the key is still resolved through the transform chain.
        assertEquals(key, keyInfoWithRetrievalMethods(key, 1, 5, true).getPublicKey());

        // One more transform than allowed: the chain is refused before it runs.
        assertNull(keyInfoWithRetrievalMethods(key, 1, 6, true).getPublicKey());

        // Without secure validation the same RetrievalMethod still resolves.
        assertEquals(key, keyInfoWithRetrievalMethods(key, 1, 6, false).getPublicKey());
    }

    @Test
    void testRetrievalMethodCountIsBounded() throws Exception {
        PublicKey key = newRsaKey();

        assertEquals(key, keyInfoWithRetrievalMethods(key, 5, 0, true).getPublicKey());

        KeyInfo tooMany = keyInfoWithRetrievalMethods(key, 6, 0, true);
        assertThrows(KeyResolverException.class, tooMany::getPublicKey);
        assertThrows(KeyResolverException.class, tooMany::getX509Certificate);
        assertThrows(KeyResolverException.class, tooMany::getSecretKey);
        assertThrows(KeyResolverException.class, tooMany::getPrivateKey);

        assertEquals(key, keyInfoWithRetrievalMethods(key, 6, 0, false).getPublicKey());
    }

}
