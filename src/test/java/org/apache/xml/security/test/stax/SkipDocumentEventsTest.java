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
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.security.cert.X509Certificate;

import javax.xml.namespace.QName;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamReader;
import javax.xml.stream.XMLStreamWriter;

import org.apache.xml.security.stax.config.Init;
import org.apache.xml.security.stax.ext.InboundXMLSec;
import org.apache.xml.security.stax.ext.OutboundXMLSec;
import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.impl.DocumentContextImpl;
import org.apache.xml.security.stax.impl.InboundSecurityContextImpl;
import org.apache.xml.security.stax.impl.InputProcessorChainImpl;
import org.apache.xml.security.stax.impl.XMLSecurityStreamReader;
import org.apache.xml.security.stax.impl.processor.input.XMLEventReaderInputProcessor;
import org.apache.xml.security.test.stax.utils.XmlReaderToWriter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Tests XMLSecurityProperties.setSkipDocumentEvents(true): the reader starts at the document element.
 */
class SkipDocumentEventsTest {

    private static final String XML = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root><child>text</child></root>";

    @BeforeEach
    void setUp() throws Exception {
        Init.init(this.getClass().getClassLoader().getResource("security-config.xml").toURI(), this.getClass());
    }

    @Test
    void testSkipDocumentEvents() throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setSkipDocumentEvents(true);
        XMLStreamReader xmlStreamReader = XMLInputFactory.newInstance().createXMLStreamReader(new StringReader(XML));
        InputProcessorChainImpl inputProcessorChain =
            new InputProcessorChainImpl(new InboundSecurityContextImpl(), new DocumentContextImpl());
        inputProcessorChain.addProcessor(new XMLEventReaderInputProcessor(properties, xmlStreamReader));

        XMLSecurityStreamReader reader = new XMLSecurityStreamReader(inputProcessorChain, properties);
        try {
            assertEquals(XMLStreamConstants.START_ELEMENT, reader.next());
            assertEquals("root", reader.getLocalName());
            assertEquals("1.0", reader.getVersion());
            assertEquals("UTF-8", reader.getCharacterEncodingScheme());
            assertEquals(XMLStreamConstants.START_ELEMENT, reader.next());
            assertEquals("child", reader.getLocalName());
        } finally {
            reader.close();
        }
    }

    /**
     * Verifies a signed document with the document events skipped.
     */
    @Test
    void testVerifySignatureSkippingDocumentEvents() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("jks");
        try (InputStream keyStoreStream = this.getClass().getClassLoader().getResource("transmitter.jks").openStream()) {
            keyStore.load(keyStoreStream, "default".toCharArray());
        }
        Key key = keyStore.getKey("transmitter", "default".toCharArray());
        X509Certificate cert = (X509Certificate) keyStore.getCertificate("transmitter");

        XMLSecurityProperties signingProperties = new XMLSecurityProperties();
        signingProperties.addAction(XMLSecurityConstants.SIGNATURE);
        signingProperties.setSignatureKey(key);
        signingProperties.setSignatureCerts(new X509Certificate[]{cert});
        signingProperties.addSignaturePart(new SecurePart(new QName("child"), SecurePart.Modifier.Element));
        OutboundXMLSec outboundXMLSec = XMLSec.getOutboundXMLSec(signingProperties);
        ByteArrayOutputStream signed = new ByteArrayOutputStream();
        XMLStreamWriter xmlStreamWriter = outboundXMLSec.processOutMessage(signed, StandardCharsets.UTF_8.name());
        XmlReaderToWriter.writeAll(
            XMLInputFactory.newInstance().createXMLStreamReader(new StringReader(XML)), xmlStreamWriter);
        xmlStreamWriter.close();

        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setSkipDocumentEvents(true);
        properties.setSignatureVerificationKey(cert.getPublicKey());
        InboundXMLSec inboundXMLSec = XMLSec.getInboundWSSec(properties);
        try (InputStream is = new ByteArrayInputStream(signed.toByteArray())) {
            XMLStreamReader reader = inboundXMLSec.processInMessage(XMLInputFactory.newInstance().createXMLStreamReader(is));
            assertEquals(XMLStreamConstants.START_ELEMENT, reader.next());
            assertEquals("root", reader.getLocalName());
            int eventType = reader.next();
            while (eventType != XMLStreamConstants.END_DOCUMENT) {
                eventType = reader.next();
            }
            reader.close();
        }
    }
}
