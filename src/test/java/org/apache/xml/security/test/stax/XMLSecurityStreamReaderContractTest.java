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

import java.io.StringReader;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;

import javax.xml.XMLConstants;
import javax.xml.namespace.QName;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamReader;

import org.apache.xml.security.stax.config.Init;
import org.apache.xml.security.stax.ext.AbstractInputProcessor;
import org.apache.xml.security.stax.ext.InputProcessorChain;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.ext.stax.XMLSecAttribute;
import org.apache.xml.security.stax.ext.stax.XMLSecEvent;
import org.apache.xml.security.stax.ext.stax.XMLSecEventFactory;
import org.apache.xml.security.stax.ext.stax.XMLSecNamespace;
import org.apache.xml.security.stax.ext.stax.XMLSecStartElement;
import org.apache.xml.security.stax.impl.DocumentContextImpl;
import org.apache.xml.security.stax.impl.InboundSecurityContextImpl;
import org.apache.xml.security.stax.impl.InputProcessorChainImpl;
import org.apache.xml.security.stax.impl.XMLSecurityStreamReader;
import org.apache.xml.security.stax.impl.processor.input.XMLEventReaderInputProcessor;
import org.apache.xml.security.stax.impl.stax.XMLSecCharactersImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Tests that XMLSecurityStreamReader follows the XMLStreamReader contract.
 */
class XMLSecurityStreamReaderContractTest {

    @BeforeEach
    void setUp() throws Exception {
        Init.init(this.getClass().getClassLoader().getResource("security-config.xml").toURI(), this.getClass());
    }

    /**
     * getTextCharacters(int, char[], int, int) copies at most the remaining characters and returns
     * how many it copied, so the text can be read in chunks.
     */
    @Test
    void testGetTextCharactersInChunks() throws Exception {
        XMLSecurityStreamReader reader = null;
        try {
            reader = newReader("<r>abcdefghij</r>", false);
            assertEquals(XMLStreamConstants.START_DOCUMENT, reader.next());
            reader.next();
            assertEquals(XMLStreamConstants.CHARACTERS, reader.next());

            StringBuilder text = new StringBuilder();
            char[] buffer = new char[4];
            int sourceStart = 0;
            int copied;
            while ((copied = reader.getTextCharacters(sourceStart, buffer, 0, buffer.length)) > 0) {
                text.append(buffer, 0, copied);
                sourceStart += copied;
            }
            assertEquals("abcdefghij", text.toString());
        } finally {
            if (reader != null) {
                reader.close();
            }
        }
    }

    /**
     * A reader without DTD support reports an entity reference without its declaration.
     */
    @Test
    void testEntityReference() throws Exception {
        String xml = "<!DOCTYPE r [<!ENTITY e \"x\">]><r>&e;</r>";
        XMLSecurityStreamReader reader = null;
        try {
            reader = newReader(xml, true);
            int eventType = reader.next();
            while (eventType != XMLStreamConstants.ENTITY_REFERENCE) {
                eventType = reader.next();
            }
            assertNull(reader.getText());
            assertEquals(0, reader.getTextLength());
            assertEquals(0, reader.getTextCharacters().length);
            assertEquals(0, reader.getTextCharacters(0, new char[1], 0, 1));
            assertEquals("e", reader.getLocalName());
            reader.require(XMLStreamConstants.ENTITY_REFERENCE, null, "e");
        } finally {
            if (reader != null) {
                reader.close();
            }
        }
    }

    /**
     * A null namespace URI in getAttributeValue means that the namespace is not checked.
     */
    @Test
    void testGetAttributeValueWithNullNamespace() throws Exception {
        XMLSecurityStreamReader reader = null;
        try {
            reader = newReader("<r xmlns:p=\"urn:p\" p:a=\"1\" b=\"2\"/>", false);
            assertEquals(XMLStreamConstants.START_DOCUMENT, reader.next());
            reader.next();
            assertEquals("1", reader.getAttributeValue(null, "a"));
            assertEquals("2", reader.getAttributeValue(null, "b"));
            assertEquals("1", reader.getAttributeValue("urn:p", "a"));
            assertNull(reader.getAttributeValue("", "a"));
            assertNull(reader.getAttributeValue(null, "c"));
        } finally {
            if (reader != null) {
                reader.close();
            }
        }
    }

    /**
     * The namespace context is available for every event, not just start elements.
     */
    @Test
    void testNamespaceContextOnTextAndEndElement() throws Exception {
        XMLSecurityStreamReader reader = null;
        try {
            reader = newReader("<r xmlns:p=\"urn:p\">text</r>", false);
            assertEquals(XMLStreamConstants.START_DOCUMENT, reader.next());
            reader.next();
            assertEquals("urn:p", reader.getNamespaceContext().getNamespaceURI("p"));
            assertEquals(XMLStreamConstants.CHARACTERS, reader.next());
            assertEquals("urn:p", reader.getNamespaceContext().getNamespaceURI("p"));
            assertEquals(XMLStreamConstants.END_ELEMENT, reader.next());
            assertEquals("urn:p", reader.getNamespaceContext().getNamespaceURI("p"));
            assertEquals(XMLStreamConstants.END_DOCUMENT, reader.next());
            assertEquals(XMLConstants.NULL_NS_URI, reader.getNamespaceContext().getNamespaceURI("p"));
        } finally {
            if (reader != null) {
                reader.close();
            }
        }
    }

    /**
     * next() reports ignorable whitespace as SPACE, as getEventType() does.
     */
    @Test
    void testIgnorableWhitespaceIsSpace() throws Exception {
        Deque<XMLSecEvent> events = new ArrayDeque<>();
        XMLSecStartElement root = XMLSecEventFactory.createXmlSecStartElement(new QName("r"), new ArrayList<XMLSecAttribute>(), new ArrayList<XMLSecNamespace>());
        events.add(XMLSecEventFactory.createXmlSecStartDocument(null, "UTF-8", null, "1.0"));
        events.add(root);
        events.add(new XMLSecCharactersImpl("  ", false, true, true, root));
        events.add(XMLSecEventFactory.createXmlSecEndElement(new QName("r")));
        events.add(XMLSecEventFactory.createXMLSecEndDocument());

        InputProcessorChainImpl inputProcessorChain =
            new InputProcessorChainImpl(new InboundSecurityContextImpl(), new DocumentContextImpl());
        inputProcessorChain.addProcessor(new QueueInputProcessor(events));
        XMLSecurityStreamReader reader = null;
        try {
            reader = new XMLSecurityStreamReader(inputProcessorChain, properties());
            assertEquals(XMLStreamConstants.START_DOCUMENT, reader.next());
            assertEquals(XMLStreamConstants.START_ELEMENT, reader.next());
            assertEquals(XMLStreamConstants.SPACE, reader.next());
            assertEquals(XMLStreamConstants.SPACE, reader.getEventType());
            assertEquals("  ", reader.getText());
            assertEquals(XMLStreamConstants.END_ELEMENT, reader.nextTag());
        } finally {
            if (reader != null) {
                reader.close();
            }
        }
    }

    private static XMLSecurityProperties properties() {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setSkipDocumentEvents(false);
        return properties;
    }

    private static XMLSecurityStreamReader newReader(String xml, boolean entityReferences) throws Exception {
        XMLInputFactory xmlInputFactory = XMLInputFactory.newInstance();
        xmlInputFactory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        if (entityReferences) {
            xmlInputFactory.setProperty(XMLInputFactory.IS_REPLACING_ENTITY_REFERENCES, false);
        }
        XMLStreamReader xmlStreamReader = xmlInputFactory.createXMLStreamReader(new StringReader(xml));

        XMLSecurityProperties properties = properties();
        InputProcessorChainImpl inputProcessorChain =
            new InputProcessorChainImpl(new InboundSecurityContextImpl(), new DocumentContextImpl());
        inputProcessorChain.addProcessor(new XMLEventReaderInputProcessor(properties, xmlStreamReader));
        return new XMLSecurityStreamReader(inputProcessorChain, properties);
    }

    private static final class QueueInputProcessor extends AbstractInputProcessor {

        private final Deque<XMLSecEvent> events;

        QueueInputProcessor(Deque<XMLSecEvent> events) {
            super(new XMLSecurityProperties());
            setPhase(XMLSecurityConstants.Phase.PREPROCESSING);
            this.events = events;
        }

        @Override
        public XMLSecEvent processHeaderEvent(InputProcessorChain inputProcessorChain) {
            return events.poll();
        }

        @Override
        public XMLSecEvent processEvent(InputProcessorChain inputProcessorChain) {
            return events.poll();
        }

        @Override
        public void doFinal(InputProcessorChain inputProcessorChain) {
            //last processor in the chain
        }
    }
}
