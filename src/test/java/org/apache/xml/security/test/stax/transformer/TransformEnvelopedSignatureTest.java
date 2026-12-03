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
package org.apache.xml.security.test.stax.transformer;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import javax.xml.namespace.QName;
import javax.xml.stream.XMLEventReader;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.events.Attribute;

import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.config.Init;
import org.apache.xml.security.stax.ext.Transformer;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityUtils;
import org.apache.xml.security.stax.ext.stax.XMLSecEvent;
import org.apache.xml.security.stax.impl.transformer.TransformEnvelopedSignature;
import org.apache.xml.security.test.stax.utils.XMLSecEventAllocator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

/**
 */
public class TransformEnvelopedSignatureTest {

    private XMLInputFactory xmlInputFactory;

    @BeforeEach
    public void setUp() throws Exception {
        Init.init(this.getClass().getClassLoader().getResource("security-config.xml").toURI(),
                this.getClass());
        this.xmlInputFactory = XMLInputFactory.newInstance();
        this.xmlInputFactory.setEventAllocator(new XMLSecEventAllocator());
        this.enclosingSignatureMarked = false;
    }

    private boolean enclosingSignatureMarked;

    /**
     * The transform only removes the ds:Signature element it is told encloses the Reference. In these
     * tests that is the first one, as the reference verifier would tell it.
     */
    private void markEnclosingSignature(TransformEnvelopedSignature transform, XMLSecEvent xmlSecEvent)
            throws XMLSecurityException {
        if (!enclosingSignatureMarked && xmlSecEvent.isStartElement()
            && XMLSecurityConstants.TAG_dsig_Signature.equals(xmlSecEvent.asStartElement().getName())) {
            transform.setProperties(Collections.singletonMap(
                TransformEnvelopedSignature.ENCLOSING_SIGNATURE, xmlSecEvent.asStartElement()));
            enclosingSignatureMarked = true;
        }
    }

    @Test
    public void testXMLSecEventToXMLSecEventAPI() throws Exception {
        TransformEnvelopedSignature transformEnvelopedSignature = new TransformEnvelopedSignature();

        final List<XMLSecEvent> xmlSecEvents = new ArrayList<>();

        Transformer transformer = new Transformer() {
            @Override
            public void setOutputStream(OutputStream outputStream) throws XMLSecurityException {
            }

            @Override
            public void setTransformer(Transformer transformer) throws XMLSecurityException {
            }

            @Override
            public void setProperties(Map<String, Object> properties) throws XMLSecurityException {
            }

            @Override
            public XMLSecurityConstants.TransformMethod getPreferredTransformMethod(XMLSecurityConstants.TransformMethod forInput) {
                return XMLSecurityConstants.TransformMethod.XMLSecEvent;
            }

            @Override
            public void transform(XMLSecEvent xmlSecEvent) throws XMLStreamException {
                xmlSecEvents.add(xmlSecEvent);
            }

            @Override
            public void transform(InputStream inputStream) throws XMLStreamException {
                fail("unexpected call to transform(InputStream");
            }

            @Override
            public void doFinal() throws XMLStreamException {
            }
        };
        transformEnvelopedSignature.setTransformer(transformer);

        XMLEventReader xmlSecEventReader = xmlInputFactory.createXMLEventReader(
                this.getClass().getClassLoader().getResourceAsStream(
                        "com/phaos/phaos-xmldsig-three/signature-rsa-enveloped.xml")
        );

        while (xmlSecEventReader.hasNext()) {
            XMLSecEvent xmlSecEvent = (XMLSecEvent) xmlSecEventReader.nextEvent();
            markEnclosingSignature(transformEnvelopedSignature, xmlSecEvent);
            transformEnvelopedSignature.transform(xmlSecEvent);
        }

        transformEnvelopedSignature.doFinal();

        assertEquals(19, xmlSecEvents.size());
    }

    @Test
    public void testXMLSecEventToInputStreamAPI() throws Exception {
        TransformEnvelopedSignature transformEnvelopedSignature = new TransformEnvelopedSignature();

        final ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();

        Transformer transformer = new Transformer() {
            @Override
            public void setOutputStream(OutputStream outputStream) throws XMLSecurityException {
            }

            @Override
            public void setTransformer(Transformer transformer) throws XMLSecurityException {
            }

            @Override
            public void setProperties(Map<String, Object> properties) throws XMLSecurityException {
            }

            @Override
            public XMLSecurityConstants.TransformMethod getPreferredTransformMethod(XMLSecurityConstants.TransformMethod forInput) {
                return XMLSecurityConstants.TransformMethod.InputStream;
            }

            @Override
            public void transform(XMLSecEvent xmlSecEvent) throws XMLStreamException {
                fail("unexpected call to transform(XMLSecEvent");
            }

            @Override
            public void transform(InputStream inputStream) throws XMLStreamException {
                try {
                    XMLSecurityUtils.copy(inputStream, byteArrayOutputStream);
                } catch (IOException e) {
                    throw new RuntimeException(e);
                }
            }

            @Override
            public void doFinal() throws XMLStreamException {
            }
        };
        transformEnvelopedSignature.setTransformer(transformer);

        XMLEventReader xmlSecEventReader = xmlInputFactory.createXMLEventReader(
                this.getClass().getClassLoader().getResourceAsStream(
                        "com/phaos/phaos-xmldsig-three/signature-rsa-enveloped.xml")
        );

        while (xmlSecEventReader.hasNext()) {
            XMLSecEvent xmlSecEvent = (XMLSecEvent) xmlSecEventReader.nextEvent();
            markEnclosingSignature(transformEnvelopedSignature, xmlSecEvent);
            transformEnvelopedSignature.transform(xmlSecEvent);
        }

        transformEnvelopedSignature.doFinal();

        assertEquals(207, byteArrayOutputStream.size());
    }

    @Test
    public void testXMLSecEventToOutputStreamStreamAPI() throws Exception {
        TransformEnvelopedSignature transformEnvelopedSignature = new TransformEnvelopedSignature();
        final ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        transformEnvelopedSignature.setOutputStream(byteArrayOutputStream);

        XMLEventReader xmlSecEventReader = xmlInputFactory.createXMLEventReader(
                this.getClass().getClassLoader().getResourceAsStream(
                        "com/phaos/phaos-xmldsig-three/signature-rsa-enveloped.xml")
        );

        while (xmlSecEventReader.hasNext()) {
            XMLSecEvent xmlSecEvent = (XMLSecEvent) xmlSecEventReader.nextEvent();
            markEnclosingSignature(transformEnvelopedSignature, xmlSecEvent);
            transformEnvelopedSignature.transform(xmlSecEvent);
        }

        transformEnvelopedSignature.doFinal();

        assertEquals(207, byteArrayOutputStream.size());
    }

    /**
     * A ds:Signature nested inside a removed ds:Signature must not end the removal early.
     */
    @Test
    void testNestedSignatureRemovedCompletely() throws Exception {
        TransformEnvelopedSignature transformEnvelopedSignature = new TransformEnvelopedSignature();
        final List<String> startElements = new ArrayList<>();
        transformEnvelopedSignature.setTransformer(new Transformer() {
            @Override
            public void setOutputStream(OutputStream outputStream) throws XMLSecurityException {
            }

            @Override
            public void setTransformer(Transformer transformer) throws XMLSecurityException {
            }

            @Override
            public void setProperties(Map<String, Object> properties) throws XMLSecurityException {
            }

            @Override
            public XMLSecurityConstants.TransformMethod getPreferredTransformMethod(XMLSecurityConstants.TransformMethod forInput) {
                return XMLSecurityConstants.TransformMethod.XMLSecEvent;
            }

            @Override
            public void transform(XMLSecEvent xmlSecEvent) throws XMLStreamException {
                if (xmlSecEvent.isStartElement()) {
                    startElements.add(xmlSecEvent.asStartElement().getName().getLocalPart());
                }
            }

            @Override
            public void transform(InputStream inputStream) throws XMLStreamException {
                fail("unexpected call to transform(InputStream");
            }

            @Override
            public void doFinal() throws XMLStreamException {
            }
        });

        String xml = "<root xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><a/>"
            + "<ds:Signature><ds:Object><ds:Signature><x/></ds:Signature><inner/></ds:Object></ds:Signature>"
            + "<b/></root>";
        XMLEventReader xmlSecEventReader = xmlInputFactory.createXMLEventReader(
            new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        while (xmlSecEventReader.hasNext()) {
            XMLSecEvent xmlSecEvent = (XMLSecEvent) xmlSecEventReader.nextEvent();
            markEnclosingSignature(transformEnvelopedSignature, xmlSecEvent);
            transformEnvelopedSignature.transform(xmlSecEvent);
        }
        transformEnvelopedSignature.doFinal();

        assertEquals(Arrays.asList("root", "a", "b"), startElements);
    }

    private static final String TWO_SIGNATURES =
        "<root xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><data/>"
        + "<ds:Signature Id=\"other\"><content/></ds:Signature>"
        + "<ds:Signature Id=\"enclosing\"><ds:SignedInfo/></ds:Signature>"
        + "</root>";

    /**
     * A ds:Signature element other than the enclosing one is signed content and must be kept.
     */
    @Test
    void testOtherSignatureKept() throws Exception {
        assertEquals(Arrays.asList("root", "data", "Signature", "content"), transformTwoSignatures("enclosing"));
    }

    /**
     * Without the enclosing Signature, no ds:Signature element is removed.
     */
    @Test
    void testNothingRemovedWithoutEnclosingSignature() throws Exception {
        assertEquals(Arrays.asList("root", "data", "Signature", "content", "Signature", "SignedInfo"),
            transformTwoSignatures(null));
    }

    private List<String> transformTwoSignatures(String enclosingId) throws Exception {
        TransformEnvelopedSignature transformEnvelopedSignature = new TransformEnvelopedSignature();
        final List<String> startElements = new ArrayList<>();
        transformEnvelopedSignature.setTransformer(new Transformer() {
            @Override
            public void setOutputStream(OutputStream outputStream) {
            }

            @Override
            public void setTransformer(Transformer transformer) {
            }

            @Override
            public void setProperties(Map<String, Object> properties) {
            }

            @Override
            public XMLSecurityConstants.TransformMethod getPreferredTransformMethod(XMLSecurityConstants.TransformMethod forInput) {
                return XMLSecurityConstants.TransformMethod.XMLSecEvent;
            }

            @Override
            public void transform(XMLSecEvent xmlSecEvent) {
                if (xmlSecEvent.isStartElement()) {
                    startElements.add(xmlSecEvent.asStartElement().getName().getLocalPart());
                }
            }

            @Override
            public void transform(InputStream inputStream) {
                fail("unexpected call to transform(InputStream");
            }

            @Override
            public void doFinal() {
            }
        });

        XMLEventReader xmlSecEventReader = xmlInputFactory.createXMLEventReader(
            new ByteArrayInputStream(TWO_SIGNATURES.getBytes(StandardCharsets.UTF_8)));
        while (xmlSecEventReader.hasNext()) {
            XMLSecEvent xmlSecEvent = (XMLSecEvent) xmlSecEventReader.nextEvent();
            if (enclosingId != null && xmlSecEvent.isStartElement()) {
                Attribute id = xmlSecEvent.asStartElement().getAttributeByName(new QName("Id"));
                if (id != null && enclosingId.equals(id.getValue())) {
                    transformEnvelopedSignature.setProperties(
                        Collections.singletonMap(
                            TransformEnvelopedSignature.ENCLOSING_SIGNATURE, xmlSecEvent.asStartElement()));
                }
            }
            transformEnvelopedSignature.transform(xmlSecEvent);
        }
        transformEnvelopedSignature.doFinal();
        return startElements;
    }
}
