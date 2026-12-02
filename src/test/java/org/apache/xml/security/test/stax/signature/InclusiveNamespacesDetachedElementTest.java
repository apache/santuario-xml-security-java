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

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;

import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamReader;

import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.config.Init;
import org.apache.xml.security.stax.ext.Transformer;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.ext.stax.XMLSecEvent;
import org.apache.xml.security.stax.ext.stax.XMLSecEventFactory;
import org.apache.xml.security.stax.ext.stax.XMLSecStartElement;
import org.apache.xml.security.stax.impl.SignaturePartDef;
import org.apache.xml.security.stax.impl.processor.output.XMLSignatureOutputProcessor;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The InclusiveNamespaces PrefixList of a Reference can name namespaces declared on the ancestors of
 * the signed element. The digest must include them even if, by the time the element reaches the
 * canonicalizer, it no longer knows its ancestors: output processors that pass events on through a
 * sub chain reset their parent elements.
 */
class InclusiveNamespacesDetachedElementTest {

    private static final String XML =
        "<r:root xmlns:r=\"urn:r\" xmlns:g=\"urn:g\"><r:parent><r:child>text</r:child></r:parent></r:root>";

    @BeforeAll
    static void setUp() throws Exception {
        Init.init(InclusiveNamespacesDetachedElementTest.class.getClassLoader().getResource("security-config.xml").toURI(),
            InclusiveNamespacesDetachedElementTest.class);
    }

    @Test
    void testInclusiveNamespaceOfDetachedElement() throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setAddExcC14NInclusivePrefixes(true);
        TestSignatureOutputProcessor processor = new TestSignatureOutputProcessor();
        processor.setXMLSecurityProperties(properties);

        XMLStreamReader reader = XMLInputFactory.newInstance().createXMLStreamReader(new StringReader(XML));
        Deque<XMLSecStartElement> openElements = new ArrayDeque<>();
        Transformer transformer = null;
        ByteArrayOutputStream digested = new ByteArrayOutputStream();
        SignaturePartDef signaturePartDef = new SignaturePartDef();
        signaturePartDef.setTransforms(new String[]{XMLSecurityConstants.NS_C14N_EXCL_OMIT_COMMENTS});
        signaturePartDef.setExcludeVisibleC14Nprefixes(true);

        while (reader.hasNext()) {
            XMLSecEvent event = XMLSecEventFactory.allocate(reader, openElements.peek());
            if (event.getEventType() == XMLStreamConstants.START_ELEMENT) {
                XMLSecStartElement startElement = event.asStartElement();
                openElements.push(startElement);
                if ("child".equals(startElement.getName().getLocalPart())) {
                    //set up the Reference while the element still knows its ancestors...
                    transformer = processor.buildTransformerChain(digested, signaturePartDef, startElement);
                    //...then lose them, as when an output processor passes the event on through a sub chain
                    event.setParentXMLSecStartElement(null);
                }
            }
            if (transformer != null) {
                transformer.transform(event);
            }
            if (event.getEventType() == XMLStreamConstants.END_ELEMENT) {
                if ("child".equals(event.asEndElement().getName().getLocalPart())) {
                    transformer.doFinal();
                    transformer = null;
                }
                openElements.pop();
            }
            reader.next();
        }

        //g is declared on the grandparent and is in the PrefixList; r is visibly utilized
        assertEquals("g", signaturePartDef.getInclusiveNamespacesPrefixes());
        assertEquals("<r:child xmlns:g=\"urn:g\" xmlns:r=\"urn:r\">text</r:child>",
            digested.toString(StandardCharsets.UTF_8.name()));
    }

    private static final class TestSignatureOutputProcessor extends XMLSignatureOutputProcessor {

        TestSignatureOutputProcessor() throws XMLSecurityException {
            super();
        }

        @Override
        public Transformer buildTransformerChain(OutputStream outputStream, SignaturePartDef signaturePartDef,
                                                 XMLSecStartElement xmlSecStartElement) throws XMLSecurityException {
            return super.buildTransformerChain(outputStream, signaturePartDef, xmlSecStartElement);
        }
    }
}
