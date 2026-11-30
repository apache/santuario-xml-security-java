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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import javax.xml.XMLConstants;
import javax.xml.namespace.QName;
import javax.xml.stream.XMLStreamException;

import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.ext.AbstractOutputProcessor;
import org.apache.xml.security.stax.ext.OutputProcessorChain;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.stax.XMLSecEvent;
import org.apache.xml.security.stax.ext.stax.XMLSecNamespace;
import org.apache.xml.security.stax.ext.stax.XMLSecStartElement;
import org.apache.xml.security.stax.impl.OutboundSecurityContextImpl;
import org.apache.xml.security.stax.impl.OutputProcessorChainImpl;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests that AbstractOutputProcessor.outputDOMElement outputs namespace declarations,
 * including the default namespace, as namespaces and not as attributes.
 */
class OutputDOMElementTest {

    @Test
    void testNamespaceDeclarationsAreOutputAsNamespaces() throws Exception {
        String xml = "<root xmlns=\"urn:default\" xmlns:p=\"urn:p\" a=\"1\" p:b=\"2\"><p:child/></root>";
        Element element = XMLUtils.read(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)), false).getDocumentElement();

        List<XMLSecEvent> events = new ArrayList<>();
        OutputProcessorChainImpl outputProcessorChain = new OutputProcessorChainImpl(new OutboundSecurityContextImpl());
        outputProcessorChain.addProcessor(new CollectingOutputProcessor(events));

        new DOMOutputProcessor().output(element, outputProcessorChain);

        XMLSecStartElement root = events.get(0).asStartElement();
        assertEquals(new QName("urn:default", "root"), root.getName());

        List<XMLSecNamespace> namespaces = root.getOnElementDeclaredNamespaces();
        assertEquals(2, namespaces.size());
        assertTrue(namespaces.stream().anyMatch(
            ns -> "".equals(ns.getPrefix()) && "urn:default".equals(ns.getNamespaceURI())));
        assertTrue(namespaces.stream().anyMatch(
            ns -> "p".equals(ns.getPrefix()) && "urn:p".equals(ns.getNamespaceURI())));

        assertEquals(2, root.getOnElementDeclaredAttributes().size());
        assertNull(root.getAttributeByName(new QName("xmlns")));
        assertNull(root.getAttributeByName(new QName(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, "xmlns")));
        assertEquals("1", root.getAttributeByName(new QName("a")).getValue());
        assertEquals("2", root.getAttributeByName(new QName("urn:p", "b")).getValue());

        XMLSecStartElement child = events.get(1).asStartElement();
        assertEquals(new QName("urn:p", "child"), child.getName());
        assertTrue(child.getOnElementDeclaredNamespaces().isEmpty());
    }

    private static final class DOMOutputProcessor extends AbstractOutputProcessor {

        DOMOutputProcessor() throws XMLSecurityException {
            super();
        }

        void output(Element element, OutputProcessorChain outputProcessorChain)
                throws XMLStreamException, XMLSecurityException {
            outputDOMElement(element, outputProcessorChain);
        }

        @Override
        public void processEvent(XMLSecEvent xmlSecEvent, OutputProcessorChain outputProcessorChain) {
        }
    }

    private static final class CollectingOutputProcessor extends AbstractOutputProcessor {

        private final List<XMLSecEvent> events;

        CollectingOutputProcessor(List<XMLSecEvent> events) throws XMLSecurityException {
            super();
            this.events = events;
            setPhase(XMLSecurityConstants.Phase.POSTPROCESSING);
        }

        @Override
        public void processEvent(XMLSecEvent xmlSecEvent, OutputProcessorChain outputProcessorChain) {
            events.add(xmlSecEvent);
        }
    }
}
