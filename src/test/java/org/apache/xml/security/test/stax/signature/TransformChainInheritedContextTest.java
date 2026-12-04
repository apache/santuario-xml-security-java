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
import java.io.OutputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;

import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamReader;

import org.apache.xml.security.c14n.Canonicalizer;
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
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * What the signed element inherits from its ancestors (namespaces and xml:* attributes for
 * inclusive canonicalization, the namespaces of the inclusive prefixes for exclusive
 * canonicalization) only applies to the first Transform, which reads the element itself. A
 * later canonicalization reads the octets of the previous one as a document of its own, which
 * has no ancestors, so the digest must be the same as when DOM applies the same Transforms.
 */
class TransformChainInheritedContextTest {

    private static final String XML =
        "<r:root xmlns:r=\"urn:r\" xmlns:g=\"urn:g\" xmlns:u=\"urn:u\" xml:lang=\"en\">"
        + "<r:parent><r:child xmlns:c=\"urn:c\" c:x=\"1\">text <c:y/></r:child></r:parent>"
        + "</r:root>";

    private static final String C14N = XMLSecurityConstants.NS_C14N_OMIT_COMMENTS;
    private static final String C14N11 = XMLSecurityConstants.NS_C14N11_OMIT_COMMENTS;
    private static final String EXCL = XMLSecurityConstants.NS_C14N_EXCL_OMIT_COMMENTS;
    private static final String ENVELOPED = XMLSecurityConstants.NS_XMLDSIG_ENVELOPED_SIGNATURE;

    @BeforeAll
    static void setUp() throws Exception {
        org.apache.xml.security.Init.init();
        Init.init(TransformChainInheritedContextTest.class.getClassLoader().getResource("security-config.xml").toURI(),
            TransformChainInheritedContextTest.class);
    }

    @ParameterizedTest
    @CsvSource({
        // a single canonicalization still gets what the element inherits
        C14N + ",false",
        EXCL + ",true",
        ENVELOPED + " " + C14N + ",false",
        ENVELOPED + " " + EXCL + ",true",
        // a later canonicalization must not get it
        EXCL + " " + C14N + ",false",
        EXCL + " " + C14N11 + ",false",
        C14N + " " + C14N11 + ",false",
        C14N + " " + EXCL + ",true",
        ENVELOPED + " " + EXCL + " " + C14N + ",false",
    })
    void testTransformChain(String transforms, boolean inclusivePrefixes) throws Exception {
        testTransforms(transforms.split(" "), inclusivePrefixes);
    }

    private void testTransforms(String[] transforms, boolean inclusivePrefixes) throws Exception {
        TestSignatureOutputProcessor processor = new TestSignatureOutputProcessor();
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setAddExcC14NInclusivePrefixes(inclusivePrefixes);
        processor.setXMLSecurityProperties(properties);

        XMLStreamReader reader = XMLInputFactory.newInstance().createXMLStreamReader(new StringReader(XML));
        Deque<XMLSecStartElement> openElements = new ArrayDeque<>();
        Transformer transformer = null;
        ByteArrayOutputStream digested = new ByteArrayOutputStream();
        SignaturePartDef signaturePartDef = new SignaturePartDef();
        signaturePartDef.setTransforms(transforms);

        while (reader.hasNext()) {
            XMLSecEvent event = XMLSecEventFactory.allocate(reader, openElements.peek());
            if (event.getEventType() == XMLStreamConstants.START_ELEMENT) {
                XMLSecStartElement startElement = event.asStartElement();
                openElements.push(startElement);
                if ("child".equals(startElement.getName().getLocalPart())) {
                    transformer = processor.buildTransformerChain(digested, signaturePartDef, startElement);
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

        String prefixList = inclusivePrefixes ? signaturePartDef.getInclusiveNamespacesPrefixes() : null;
        assertEquals(transformUsingDOM(transforms, prefixList), digested.toString(StandardCharsets.UTF_8.name()));
    }

    /**
     * Apply the Transforms as DOM does: the first to the element, every later one to the octets
     * of the one before, parsed as a document of its own.
     */
    private static String transformUsingDOM(String[] transforms, String prefixList) throws Exception {
        Document document = XMLUtils.read(new ByteArrayInputStream(XML.getBytes(StandardCharsets.UTF_8)), false);
        Node node = document.getElementsByTagNameNS("urn:r", "child").item(0);
        byte[] octets = null;
        for (String transform : transforms) {
            if (ENVELOPED.equals(transform)) {
                // there is no Signature in the element
                continue;
            }
            if (octets != null) {
                node = XMLUtils.read(new ByteArrayInputStream(octets), false);
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            if (EXCL.equals(transform) && prefixList != null) {
                Canonicalizer.getInstance(transform).canonicalizeSubtree(node, prefixList, out);
            } else {
                Canonicalizer.getInstance(transform).canonicalizeSubtree(node, out);
            }
            octets = out.toByteArray();
        }
        return new String(octets, StandardCharsets.UTF_8);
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
