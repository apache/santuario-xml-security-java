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
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.security.cert.X509Certificate;

import javax.xml.namespace.QName;
import javax.xml.stream.XMLStreamReader;
import javax.xml.stream.XMLStreamWriter;

import org.apache.xml.security.stax.ext.OutboundXMLSec;
import org.apache.xml.security.stax.ext.SecurePart;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.test.stax.utils.XmlReaderToWriter;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * With setAddExcC14NInclusivePrefixes(true), only an exclusive canonicalization (without comments)
 * Transform gets an InclusiveNamespaces element: the other Transforms take no PrefixList.
 */
class InclusiveNamespacesTransformsTest extends AbstractSignatureCreationTest {

    @ParameterizedTest
    @ValueSource(strings = {
        XMLSecurityConstants.NS_C14N_OMIT_COMMENTS,
        XMLSecurityConstants.NS_C14N11_OMIT_COMMENTS,
        XMLSecurityConstants.NS_C14N_EXCL_WITH_COMMENTS,
        XMLSecurityConstants.NS_C14N_EXCL_OMIT_COMMENTS,
    })
    void testInclusiveNamespacesOnlyForExclusiveC14N(String transform) throws Exception {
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
        properties.setSignatureCanonicalizationAlgorithm(XMLSecurityConstants.NS_C14N_EXCL_OMIT_COMMENTS);
        properties.setAddExcC14NInclusivePrefixes(true);
        properties.addSignaturePart(new SecurePart(new QName("urn:example:po", "PaymentInfo"),
            SecurePart.Modifier.Element, new String[]{transform}, "http://www.w3.org/2001/04/xmlenc#sha256"));

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        OutboundXMLSec outboundXMLSec = XMLSec.getOutboundXMLSec(properties);
        XMLStreamWriter xmlStreamWriter =
            outboundXMLSec.processOutMessage(baos, StandardCharsets.UTF_8.name());
        try (InputStream sourceDocument = this.getClass().getClassLoader().getResourceAsStream(
                "ie/baltimore/merlin-examples/merlin-xmlenc-five/plaintext.xml")) {
            XMLStreamReader xmlStreamReader = xmlInputFactory.createXMLStreamReader(sourceDocument);
            XmlReaderToWriter.writeAll(xmlStreamReader, xmlStreamWriter);
        }
        xmlStreamWriter.close();

        byte[] output = baos.toByteArray();
        Document document;
        try (InputStream is = new ByteArrayInputStream(output)) {
            document = XMLUtils.read(is, false);
        }

        //the Transform of the Reference has an InclusiveNamespaces child only for exclusive c14n
        Element transformElement = (Element) document.getElementsByTagNameNS(
            XMLSecurityConstants.TAG_dsig_Transform.getNamespaceURI(),
            XMLSecurityConstants.TAG_dsig_Transform.getLocalPart()).item(0);
        assertEquals(transform, transformElement.getAttribute("Algorithm"));
        NodeList inclusiveNamespaces = transformElement.getElementsByTagNameNS(
            XMLSecurityConstants.TAG_c14nExcl_InclusiveNamespaces.getNamespaceURI(),
            XMLSecurityConstants.TAG_c14nExcl_InclusiveNamespaces.getLocalPart());
        assertEquals(XMLSecurityConstants.NS_C14N_EXCL_OMIT_COMMENTS.equals(transform) ? 1 : 0,
            inclusiveNamespaces.getLength());

        verifyUsingDOM(document, cert, properties.getSignatureSecureParts());
    }
}
