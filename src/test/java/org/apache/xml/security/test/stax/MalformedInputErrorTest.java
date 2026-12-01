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
package org.apache.xml.security.test.stax;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamReader;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import org.apache.xml.security.encryption.EncryptedData;
import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.stax.ext.InboundXMLSec;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.test.stax.utils.StAX2DOM;
import org.apache.xml.security.transforms.Transforms;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests that malformed signed or encrypted documents are rejected with an XMLSecurityException
 * rather than a NullPointerException.
 */
class MalformedInputErrorTest {

    private static final String XENC = "http://www.w3.org/2001/04/xmlenc#";
    private static final String DSIG = "http://www.w3.org/2000/09/xmldsig#";
    private static final String XENC11 = "http://www.w3.org/2009/xmlenc11#";

    private static KeyPair rsaKeyPair;

    @BeforeAll
    static void setUp() throws Exception {
        org.apache.xml.security.Init.init();
        KeyPairGenerator rsaKpg = KeyPairGenerator.getInstance("RSA");
        rsaKpg.initialize(2048);
        rsaKeyPair = rsaKpg.genKeyPair();
    }

    /**
     * A SignatureMethod with an algorithm that is not a signature algorithm (here a digest).
     */
    @Test
    void testSignatureMethodNotASignatureAlgorithm() throws Exception {
        Document doc = XMLUtils.read(new ByteArrayInputStream(
            "<root><secret Id=\"s\">value</secret></root>".getBytes(StandardCharsets.UTF_8)), false);
        Element secret = (Element) doc.getDocumentElement().getFirstChild();
        secret.setIdAttributeNS(null, "Id", true);

        XMLSignature sig = new XMLSignature(doc, "", XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256,
            "http://www.w3.org/2001/10/xml-exc-c14n#");
        doc.getDocumentElement().appendChild(sig.getElement());
        Transforms transforms = new Transforms(doc);
        transforms.addTransform("http://www.w3.org/2001/10/xml-exc-c14n#");
        sig.addDocument("#s", transforms, XENC + "sha256");
        sig.sign(rsaKeyPair.getPrivate());

        Element signatureMethod = (Element) doc.getElementsByTagNameNS(DSIG, "SignatureMethod").item(0);
        signatureMethod.setAttributeNS(null, "Algorithm", XENC + "sha256");

        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setSignatureVerificationKey(rsaKeyPair.getPublic());
        assertCleanFailure(() -> process(doc, properties));
    }

    /**
     * An EncryptedData without an EncryptionMethod.
     */
    @Test
    void testEncryptedDataWithoutEncryptionMethod() throws Exception {
        Document doc = encrypt();
        Element encryptedData = (Element) doc.getElementsByTagNameNS(XENC, "EncryptedData").item(0);
        Element encryptionMethod = firstChild(encryptedData, XENC, "EncryptionMethod");
        encryptedData.removeChild(encryptionMethod);

        assertCleanFailure(() -> process(doc, decryptionProperties()));
    }

    /**
     * An RSA-OAEP EncryptedKey with a DigestMethod that cannot be mapped to a JCE algorithm.
     */
    @Test
    void testEncryptedKeyUnknownOAEPDigest() throws Exception {
        Document doc = encrypt();
        Element encryptedKey = (Element) doc.getElementsByTagNameNS(XENC, "EncryptedKey").item(0);
        Element encryptionMethod = firstChild(encryptedKey, XENC, "EncryptionMethod");
        firstChild(encryptionMethod, DSIG, "DigestMethod").setAttributeNS(null, "Algorithm", "urn:unknown");

        assertCleanFailure(() -> process(doc, decryptionProperties()));
    }

    /**
     * An RSA-OAEP EncryptedKey with an MGF that cannot be mapped to a JCE algorithm.
     */
    @Test
    void testEncryptedKeyUnknownMGF() throws Exception {
        Document doc = encrypt();
        Element encryptedKey = (Element) doc.getElementsByTagNameNS(XENC, "EncryptedKey").item(0);
        Element encryptionMethod = firstChild(encryptedKey, XENC, "EncryptionMethod");
        firstChild(encryptionMethod, XENC11, "MGF").setAttributeNS(null, "Algorithm", "urn:unknown");

        assertCleanFailure(() -> process(doc, decryptionProperties()));
    }

    private static Document encrypt() throws Exception {
        Document doc = XMLUtils.read(new ByteArrayInputStream(
            "<root><secret>value</secret></root>".getBytes(StandardCharsets.UTF_8)), false);

        KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
        keyGenerator.init(128);
        SecretKey key = keyGenerator.generateKey();

        XMLCipher keyCipher = XMLCipher.getInstance(XMLCipher.RSA_OAEP_11, null, XENC + "sha256");
        keyCipher.init(XMLCipher.WRAP_MODE, rsaKeyPair.getPublic());
        EncryptedKey encryptedKey = keyCipher.encryptKey(doc, key, XENC11 + "mgf1sha256", null);

        XMLCipher cipher = XMLCipher.getInstance(XMLCipher.AES_128);
        cipher.init(XMLCipher.ENCRYPT_MODE, key);
        EncryptedData encryptedData = cipher.getEncryptedData();
        KeyInfo keyInfo = new KeyInfo(doc);
        keyInfo.add(encryptedKey);
        encryptedData.setKeyInfo(keyInfo);
        cipher.doFinal(doc, (Element) doc.getDocumentElement().getFirstChild(), false);
        return doc;
    }

    private static XMLSecurityProperties decryptionProperties() {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        Key privateKey = rsaKeyPair.getPrivate();
        properties.setDecryptionKey(privateKey);
        return properties;
    }

    private static Element firstChild(Element parent, String namespace, String localName) {
        Element child = (Element) parent.getElementsByTagNameNS(namespace, localName).item(0);
        assertTrue(child != null && child.getParentNode() == parent, localName);
        return child;
    }

    private static void process(Document doc, XMLSecurityProperties properties) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        TransformerFactory.newInstance().newTransformer().transform(new DOMSource(doc), new StreamResult(baos));

        InboundXMLSec inboundXMLSec = XMLSec.getInboundWSSec(properties);
        try (InputStream is = new ByteArrayInputStream(baos.toByteArray())) {
            XMLStreamReader xmlStreamReader = XMLInputFactory.newInstance().createXMLStreamReader(is);
            StAX2DOM.readDoc(inboundXMLSec.processInMessage(xmlStreamReader));
        }
    }

    private static void assertCleanFailure(Executable executable) {
        Throwable thrown = assertThrows(Exception.class, executable);
        boolean securityException = false;
        for (Throwable t = thrown; t != null; t = t.getCause()) {
            assertFalse(t instanceof NullPointerException, "NullPointerException: " + t);
            securityException |= t instanceof XMLSecurityException;
        }
        assertTrue(securityException, () -> "no XMLSecurityException in " + thrown);
    }
}
