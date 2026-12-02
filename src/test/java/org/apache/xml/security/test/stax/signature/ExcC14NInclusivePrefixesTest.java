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
import java.io.InputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import javax.xml.namespace.QName;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamReader;
import javax.xml.stream.XMLStreamWriter;

import org.apache.xml.security.stax.ext.OutboundXMLSec;
import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.ext.XMLSecurityUtils;
import org.apache.xml.security.stax.ext.stax.XMLSecEvent;
import org.apache.xml.security.stax.ext.stax.XMLSecEventFactory;
import org.apache.xml.security.stax.ext.stax.XMLSecStartElement;
import org.apache.xml.security.test.XmlSecTestEnvironment;
import org.apache.xml.security.test.stax.utils.XmlReaderToWriter;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Tests the InclusiveNamespaces PrefixList: it holds the namespaces declared on all ancestors of
 * the signed element, its parent included, as in WSS4J's DOM code.
 */
class ExcC14NInclusivePrefixesTest extends AbstractSignatureCreationTest {

    private static final String XML =
        "<r:root xmlns:r=\"urn:r\" xmlns:u=\"urn:u\">"
        + "<r:parent xmlns:p=\"urn:p\" xmlns=\"urn:d\">"
        + "<r:child xmlns:c=\"urn:c\" xmlns:a=\"urn:a\" a:x=\"1\">text</r:child>"
        + "</r:parent>"
        + "</r:root>";

    @Test
    void testPrefixesIncludeParentDeclarations() throws Exception {
        XMLSecStartElement child = findChild();
        assertEquals(new HashSet<>(Arrays.asList("#default", "p", "r", "u")),
            XMLSecurityUtils.getExcC14NInclusiveNamespacePrefixes(child, false));
    }

    @Test
    void testExcludeVisibleRemovesOnlyTheElementsOwnPrefixes() throws Exception {
        XMLSecStartElement child = findChild();
        //c and a are declared on the element, a is used by its attribute and r by its name
        assertEquals(new HashSet<>(Arrays.asList("#default", "p", "u")),
            XMLSecurityUtils.getExcC14NInclusiveNamespacePrefixes(child, true));
    }

    /**
     * The p and default namespaces declared on the signed element's parent end up in the signature,
     * which still verifies.
     */
    @Test
    void testSignatureWithParentDeclarations() throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.addAction(XMLSecurityConstants.SIGNATURE);
        KeyStore keyStore = KeyStore.getInstance("jks");
        keyStore.load(
                this.getClass().getClassLoader().getResource("transmitter.jks").openStream(),
                "default".toCharArray()
        );
        Key key = keyStore.getKey("transmitter", "default".toCharArray());
        properties.setSignatureKey(key);
        X509Certificate cert = (X509Certificate) keyStore.getCertificate("transmitter");
        properties.setSignatureCerts(new X509Certificate[]{cert});
        properties.setSignatureCanonicalizationAlgorithm(XMLSecurityConstants.NS_C14N_EXCL);
        properties.setAddExcC14NInclusivePrefixes(true);
        SecurePart securePart = new SecurePart(new QName("urn:r", "child"), SecurePart.Modifier.Element,
            new String[]{XMLSecurityConstants.NS_C14N_EXCL_OMIT_COMMENTS},
            "http://www.w3.org/2001/04/xmlenc#sha256");
        properties.addSignaturePart(securePart);

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        OutboundXMLSec outboundXMLSec = XMLSec.getOutboundXMLSec(properties);
        XMLStreamWriter xmlStreamWriter = outboundXMLSec.processOutMessage(baos, StandardCharsets.UTF_8.name());
        XmlReaderToWriter.writeAll(xmlInputFactory.createXMLStreamReader(new StringReader(XML)), xmlStreamWriter);
        xmlStreamWriter.close();

        Document document;
        try (InputStream is = new ByteArrayInputStream(baos.toByteArray())) {
            document = XMLUtils.read(is, false);
        }
        NodeList nodeList = document.getElementsByTagNameNS(
            XMLSecurityConstants.TAG_c14nExcl_InclusiveNamespaces.getNamespaceURI(),
            XMLSecurityConstants.TAG_c14nExcl_InclusiveNamespaces.getLocalPart());
        assertEquals(2, nodeList.getLength());
        //SignedInfo: the namespaces declared on the ancestors of the element the Signature is
        //inserted into (the root element here, so none), as before
        assertEquals("", ((Element) nodeList.item(0)).getAttribute("PrefixList"));
        //Reference to the child
        assertEquals("#default p u", ((Element) nodeList.item(1)).getAttribute("PrefixList"));

        verifyUsingDOM(document, cert, properties.getSignatureSecureParts());
    }

    private XMLSecStartElement findChild() throws Exception {
        XMLStreamReader reader = xmlInputFactory.createXMLStreamReader(new StringReader(XML));
        XMLSecStartElement parent = null;
        while (reader.hasNext()) {
            XMLSecEvent event = XMLSecEventFactory.allocate(reader, parent);
            if (event.getEventType() == XMLStreamConstants.START_ELEMENT) {
                parent = event.asStartElement();
                if ("child".equals(parent.getName().getLocalPart())) {
                    return parent;
                }
            } else if (event.getEventType() == XMLStreamConstants.END_ELEMENT && parent != null) {
                parent = parent.getParentXMLSecStartElement();
            }
            reader.next();
        }
        throw new AssertionError("child not found");
    }
}
