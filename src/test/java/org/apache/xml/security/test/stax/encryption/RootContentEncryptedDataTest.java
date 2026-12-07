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
package org.apache.xml.security.test.stax.encryption;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamReader;

import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.ext.InboundXMLSec;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.utils.EncryptionConstants;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * An EncryptedData of Type Content stands for the content of its parent element. As the
 * document element it has none, which the StAX decryptor must report rather than fail with a
 * NullPointerException.
 */
class RootContentEncryptedDataTest {

    private static SecretKey key;

    @BeforeAll
    static void setUp() throws Exception {
        org.apache.xml.security.Init.init();
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        key = kg.generateKey();
    }

    @Test
    void testRootEncryptedDataOfTypeContentRejected() throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(
            "<doc><secret>Top secret</secret></doc>".getBytes(StandardCharsets.UTF_8)));
        // Encrypting the document element makes the EncryptedData the document element
        XMLCipher cipher = XMLCipher.getInstance(XMLCipher.AES_128_GCM);
        cipher.init(XMLCipher.ENCRYPT_MODE, key);
        cipher.doFinal(doc, doc.getDocumentElement(), false);
        doc.getDocumentElement().setAttributeNS(null, EncryptionConstants._ATT_TYPE, EncryptionConstants.TYPE_CONTENT);

        ByteArrayOutputStream serialized = new ByteArrayOutputStream();
        XMLUtils.outputDOM(doc, serialized);
        XMLStreamReader reader = XMLInputFactory.newInstance().createXMLStreamReader(
            new ByteArrayInputStream(serialized.toByteArray()));

        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setDecryptionKey(key);
        InboundXMLSec inboundXMLSec = XMLSec.getInboundWSSec(properties);
        XMLStreamReader securityReader = inboundXMLSec.processInMessage(reader);

        Exception ex = assertThrows(Exception.class, () -> {
            while (securityReader.hasNext()) {
                securityReader.next();
            }
        });
        for (Throwable t = ex; t != null; t = t.getCause()) {
            assertFalse(t instanceof NullPointerException, "NullPointerException in chain");
            if (t instanceof XMLSecurityException && t.getMessage().contains("has no parent element")) {
                return;
            }
        }
        fail("Missing parent element not reported", ex);
    }
}
