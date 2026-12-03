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
package org.apache.xml.security.test.stax.c14n;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;

import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamReader;

import org.apache.xml.security.c14n.Canonicalizer;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.stax.XMLSecEvent;
import org.apache.xml.security.stax.ext.stax.XMLSecEventFactory;
import org.apache.xml.security.stax.ext.stax.XMLSecStartElement;
import org.apache.xml.security.stax.impl.transformer.canonicalizer.Canonicalizer11_OmitCommentsTransformer;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.w3c.dom.Document;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Canonical XML 1.1 of the subtree of element b, with xml:base on b and its ancestors, must match
 * the DOM canonicalizer. An empty xml:base is output when b declares it itself, but not when it is
 * only inherited.
 */
class Canonicalizer11XmlBaseTest {

    @BeforeAll
    static void setUp() {
        org.apache.xml.security.Init.init();
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "<a><b xml:base=\"\" x=\"1\">t</b></a>",
        "<a xml:base=\"\"><b xml:base=\"\">t</b></a>",
        "<a><b xml:base=\"\"><c>t</c></b></a>",
        "<a xml:base=\"\"><b>t</b></a>",
        "<a xml:base=\"http://example.com/x/\"><b xml:base=\"\">t</b></a>",
        "<a xml:base=\"http://example.com/x/\"><b>t</b></a>",
        "<a xml:base=\"http://example.com/x/\"><b xml:base=\"y/\">t</b></a>",
        "<a><b xml:base=\"http://example.com/z/\">t</b></a>",
        "<a xml:base=\"\"><b xml:base=\"y/\">t</b></a>",
        "<r xml:base=\"http://example.com/x/\"><a xml:base=\"\"><b>t</b></a></r>",
    })
    void testXmlBaseMatchesDOM(String xml) throws Exception {
        assertEquals(canonicalizeUsingDOM(xml), canonicalizeUsingStAX(xml));
    }

    private static String canonicalizeUsingStAX(String xml) throws Exception {
        Canonicalizer11_OmitCommentsTransformer canonicalizer = new Canonicalizer11_OmitCommentsTransformer();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        canonicalizer.setOutputStream(out);

        XMLStreamReader reader = XMLInputFactory.newInstance().createXMLStreamReader(new StringReader(xml));
        Deque<XMLSecStartElement> openElements = new ArrayDeque<>();
        int depthInB = 0;
        while (reader.hasNext()) {
            XMLSecEvent event = XMLSecEventFactory.allocate(reader, openElements.peek());
            if (event.isStartElement()) {
                openElements.push(event.asStartElement());
                if (depthInB > 0 || "b".equals(event.asStartElement().getName().getLocalPart())) {
                    depthInB++;
                }
            }
            if (depthInB > 0) {
                canonicalizer.transform(event);
            }
            if (event.isEndElement()) {
                openElements.pop();
                if (depthInB > 0) {
                    depthInB--;
                }
            }
            reader.next();
        }
        canonicalizer.doFinal();
        return out.toString(StandardCharsets.UTF_8.name());
    }

    private static String canonicalizeUsingDOM(String xml) throws Exception {
        Document document = XMLUtils.read(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)), false);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Canonicalizer.getInstance(XMLSecurityConstants.NS_C14N11_OMIT_COMMENTS)
            .canonicalizeSubtree(document.getElementsByTagName("b").item(0), out);
        return out.toString(StandardCharsets.UTF_8.name());
    }
}
