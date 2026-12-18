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
package org.apache.xml.security.extension.xades;

import org.apache.xml.security.Init;
import org.apache.xml.security.algorithms.MessageDigestAlgorithm;
import org.apache.xml.security.c14n.Canonicalizer;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.extension.SignatureExtensionException;
import org.apache.xml.security.extension.SignaturePreProcessor;
import org.apache.xml.security.signature.ObjectContainer;
import org.apache.xml.security.signature.Reference;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.test.dom.TestUtils;
import org.apache.xml.security.testutils.SelfSignedCertGenerator;
import org.apache.xml.security.transforms.Transforms;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the options of {@link XAdESSignatureProcessor}: what its builder refuses, and that everything it
 * accepts results in a signature that {@link XAdESBBValidator} accepts by default.
 */
class XAdESSignatureProcessorTest {

    private static KeyPair keyPair;
    private static X509Certificate cert;

    @BeforeAll
    static void setup() throws Exception {
        Init.init();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        keyPair = kpg.generateKeyPair();
        cert = SelfSignedCertGenerator.generate(keyPair, "SHA256withRSA", "CN=ProcessorTest", 365);
    }

    static Set<String> allowedTransforms() {
        return XAdESConstants.ALLOWED_SIGNED_PROPERTIES_TRANSFORMS;
    }

    static Set<String> approvedDigests() {
        return XAdESConstants.APPROVED_CERT_DIGEST_ALGORITHM_URIS;
    }

    @ParameterizedTest
    @ValueSource(strings = {
            Transforms.TRANSFORM_XPATH,
            Transforms.TRANSFORM_XPATH2FILTER,
            Transforms.TRANSFORM_XSLT,
            Transforms.TRANSFORM_ENVELOPED_SIGNATURE,
            Transforms.TRANSFORM_BASE64_DECODE,
            "urn:unknown",
            ""})
    void builderRefusesTransformsTheValidatorRejects(String algorithm) {
        XAdESSignatureProcessor.Builder builder = builder()
                .addReferenceTransformAlgorithm(Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS)
                .addReferenceTransformAlgorithm(algorithm);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, builder::build);
        assertTrue(e.getMessage().startsWith("Transform not allowed"), e.getMessage());
    }

    @Test
    void builderLimitsTheNumberOfTransforms() throws Exception {
        XAdESSignatureProcessor.Builder builder = builder();
        for (int i = 0; i < Reference.MAXIMUM_TRANSFORM_COUNT; i++) {
            builder.addReferenceTransformAlgorithm(Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        }
        assertValid(signAndParse(builder));

        builder.addReferenceTransformAlgorithm(Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, builder::build);
        assertTrue(e.getMessage().startsWith("Too many transforms"), e.getMessage());
    }

    @ParameterizedTest
    @MethodSource("allowedTransforms")
    void everyAllowedTransformPassesValidation(String algorithm) throws Exception {
        assertValid(signAndParse(builder().addReferenceTransformAlgorithm(algorithm)));
    }

    @Test
    void noTransformPassesValidation() throws Exception {
        assertValid(signAndParse(builder()));
    }

    @ParameterizedTest
    @MethodSource("approvedDigests")
    void everyApprovedDigestPassesValidation(String algorithm) throws Exception {
        Element signature = signAndParse(builder()
                .withCertificateDigestAlgorithmURI(algorithm)
                .withSignedPropertiesDigestAlgorithmURI(algorithm));

        assertValid(signature);
        assertEquals(algorithm, signedPropertiesReference(signature).getMessageDigestAlgorithm().getAlgorithmURI());
    }

    @ParameterizedTest
    @ValueSource(strings = {MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1, "urn:unknown"})
    void weakAlgorithmOptionDoesNotApplyToSignedPropertiesDigest(String algorithm) {
        XAdESSignatureProcessor.Builder builder = builder()
                .withAllowWeakAlgorithms(true)
                .withCertificateDigestAlgorithmURI(MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1);
        assertDoesNotThrow(builder::build);

        builder.withSignedPropertiesDigestAlgorithmURI(algorithm);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, builder::build);
        assertTrue(e.getMessage().startsWith("signedPropertiesDigestAlgorithmURI"), e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {"UTC", "Europe/Brussels", "America/New_York"})
    void signingTimeIsTakenFromTheClockInUtc(String zone) throws Exception {
        Clock clock = Clock.fixed(Instant.parse("2026-01-31T23:30:00Z"), ZoneId.of(zone));
        Element signature = signAndParse(builder().withClock(clock));

        assertValid(signature);
        assertEquals("2026-01-31T23:30:00Z", signature.getElementsByTagNameNS(
                XAdESConstants.XADES_V132_NS, "SigningTime").item(0).getTextContent());
    }

    @Test
    void defaultSigningTimeIsUtc() throws Exception {
        String signingTime = signAndParse(builder()).getElementsByTagNameNS(
                XAdESConstants.XADES_V132_NS, "SigningTime").item(0).getTextContent();
        assertTrue(signingTime.endsWith("Z"), signingTime);
    }

    @Test
    void baselineProperties() throws Exception {
        Element signature = signAndParse(builder().withSignatureCity("Brussels").withSignatureCountryName("BE"));

        assertValid(signature);
        assertEquals(1, count(signature, "SigningTime"));
        assertEquals(1, count(signature, "SigningCertificateV2"));
        assertEquals(1, count(signature, "SignatureProductionPlaceV2"));
        assertEquals(1, count(signature, "DataObjectFormat"));
        for (String notAllowed : new String[] {"SigningCertificate", "SignatureProductionPlace", "SignerRole",
                "IssuerSerial", "IssuerSerialV2"}) {
            assertEquals(0, count(signature, notAllowed), notAllowed);
        }
    }

    @Test
    void everyDataReferenceGetsItsFormat() throws Exception {
        XMLSignature sig = newSignature();
        Document doc = sig.getElement().getOwnerDocument();
        addObject(sig, "object", "image/png", "http://www.w3.org/2000/09/xmldsig#base64");
        sig.addDocument("#object", null, XMLCipher.SHA256, "own-id", null);
        sig.addDocument("#xpointer(id('object'))", null, XMLCipher.SHA256);
        // The referenced signature value is not a data object
        Element value = doc.createElementNS(null, "Value");
        value.setAttributeNS(null, "Id", "value");
        value.setIdAttributeNS(null, "Id", true);
        doc.getDocumentElement().appendChild(value);
        sig.addDocument("#value", null, XMLCipher.SHA256, "counter",
                XAdESConstants.REFERENCE_TYPE_COUNTERSIGNED_SIGNATURE);
        sig.addPreProcessor(builder()
                .withMimeType("#object", "image/png")
                .withMimeType("#xpointer(id('object'))", "image/png").build());
        sig.sign(keyPair.getPrivate());

        assertValid(sig.getElement());
        NodeList formats = properties(sig.getElement(), "DataObjectFormat");
        assertEquals(3, formats.getLength());
        String[] types = {"text/xml", "image/png", "image/png"};
        for (int i = 0; i < types.length; i++) {
            Element format = (Element) formats.item(i);
            String referenceId = sig.getSignedInfo().item(i).getId();
            assertFalse(referenceId.isEmpty());
            assertEquals("#" + referenceId, format.getAttribute("ObjectReference"));
            assertEquals(types[i], properties(format, "MimeType").item(0).getTextContent());
            assertEquals(i == 0 ? 0 : 1, count(format, "Encoding"));
        }
        assertEquals("own-id", sig.getSignedInfo().item(1).getId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "text", "text/", "/xml", "text/xml; charset=UTF-8", "text/xml\n", "a/b/c", "te xt/xml"})
    void invalidMimeTypeIsRefused(String mimeType) {
        XAdESSignatureProcessor.Builder builder = XAdESSignatureProcessor.builder(cert);
        assertThrows(IllegalArgumentException.class, () -> builder.withDefaultMimeType(mimeType));
        assertThrows(IllegalArgumentException.class, () -> builder.withMimeType("", mimeType));
    }

    @Test
    void certificateIsAddedToKeyInfo() throws Exception {
        // No ds:KeyInfo, and a ds:KeyInfo without ds:X509Data
        for (boolean withKeyValue : new boolean[] {false, true}) {
            XMLSignature sig = newSignatureWithoutKeyInfo();
            if (withKeyValue) {
                sig.addKeyInfo(cert.getPublicKey());
            }
            sig.addPreProcessor(builder().build());
            sig.sign(keyPair.getPrivate());

            assertValid(sig.getElement());
            assertEquals(cert, sig.getKeyInfo().getX509Certificate());
            assertEquals(1, sig.getKeyInfo().lengthX509Data());
        }
    }

    @Test
    void existingCertificateIsNotAddedAgain() throws Exception {
        XMLSignature sig = newSignature();
        sig.addPreProcessor(builder().build());
        sig.sign(keyPair.getPrivate());
        assertEquals(1, sig.getKeyInfo().lengthX509Data());
        assertEquals(1, sig.getKeyInfo().itemX509Data(0).lengthCertificate());
    }

    @Test
    void refusesSignatureWithoutDataReference() throws Exception {
        Document doc = TestUtils.newDocument();
        doc.appendChild(doc.createElementNS(null, "Root"));
        XMLSignature sig = new XMLSignature(doc, null, XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256,
                Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        doc.getDocumentElement().appendChild(sig.getElement());
        assertRefused(sig, builder(), "no ds:Reference to a data object");
    }

    @Test
    void refusesToRunTwice() throws Exception {
        XMLSignature sig = newSignature();
        sig.addPreProcessor(builder().build());
        sig.sign(keyPair.getPrivate());
        assertRefused(sig, builder(), "already has XAdES QualifyingProperties");

        // Also if only the reference is left
        sig.getElement().removeChild(sig.getObjectItem(0).getElement());
        assertRefused(sig, builder(), "already has a SignedProperties reference");
    }

    @Test
    void refusesMissingMimeType() throws Exception {
        assertRefused(newSignature(), XAdESSignatureProcessor.builder(cert), "No MIME type configured");
        assertRefused(newSignature(), XAdESSignatureProcessor.builder(cert).withMimeType("#other", "text/xml"),
                "No MIME type configured");
    }

    @Test
    void refusesMimeTypeForUnusedUri() throws Exception {
        // The default MIME type must not hide a typing error
        XMLSignature sig = newSignature();
        addObject(sig, "invoice", "application/pdf", null);
        sig.addDocument("#invoice", null, XMLCipher.SHA256);
        assertRefused(sig, XAdESSignatureProcessor.builder(cert).withDefaultMimeType("application/pdf")
                .withMimeType("", "text/xml").withMimeType("#invioce", "application/pdf"),
                "no ds:Reference to a data object has: [#invioce]");

        // All of them are reported
        assertRefused(newSignature(), builder().withMimeType("#b", "text/xml").withMimeType("", "text/xml")
                .withMimeType("#a", "text/xml"), "has: [#a, #b]");
    }

    @Test
    void refusesMimeTypeForCountersignedSignature() throws Exception {
        XMLSignature sig = newSignature();
        sig.addDocument("#value", null, XMLCipher.SHA256, "counter",
                XAdESConstants.REFERENCE_TYPE_COUNTERSIGNED_SIGNATURE);
        assertRefused(sig, builder().withMimeType("#value", "text/xml"), "has: [#value]");
    }

    @Test
    void refusesMimeTypeThatDiffersFromObject() throws Exception {
        XMLSignature sig = newSignature();
        addObject(sig, "object", "image/png", null);
        sig.addDocument("#object", null, XMLCipher.SHA256);
        assertRefused(sig, builder(), "but the ds:Object has 'image/png'");
    }

    @Test
    void refusesX509DataWithoutSigningCertificate() throws Exception {
        XMLSignature sig = newSignatureWithoutKeyInfo();
        sig.addKeyInfo(SelfSignedCertGenerator.generate(keyPair, "SHA256withRSA", "CN=Other", 365));
        assertRefused(sig, builder(), "does not contain the signing certificate");
    }

    @Test
    void refusesParsedSignatureWithoutKeyInfo() throws Exception {
        XMLSignature sig = newSignatureWithoutKeyInfo();
        sig.sign(keyPair.getPrivate());
        assertRefused(new XMLSignature(sig.getElement(), ""), builder(), "parsed without a ds:KeyInfo");
    }

    @Test
    void refusesDuplicateReferenceIds() throws Exception {
        XMLSignature sig = newSignatureWithoutKeyInfo();
        sig.addDocument("", null, XMLCipher.SHA256, "same", null);
        sig.addDocument("", null, XMLCipher.SHA256, "same", null);
        assertRefused(sig, builder(), "More than one ds:Reference has the Id 'same'");
    }

    @Test
    void refusesReferenceAddedLater() throws Exception {
        assertLaterChangeRefused(sig -> sig.addDocument("#late", null, XMLCipher.SHA256, "late-id", null),
                "The ds:Reference with URI '#late' has no DataObjectFormat");
        assertLaterChangeRefused(sig -> sig.addDocument("#late", null, XMLCipher.SHA256),
                "The ds:Reference with URI '#late' has no DataObjectFormat");
    }

    @Test
    void refusesLaterReferenceThatReusesAnId() throws Exception {
        assertLaterChangeRefused(
                sig -> sig.addDocument("#late", null, XMLCipher.SHA256, sig.getSignedInfo().item(0).getId(), null),
                "is not unique");
    }

    @Test
    void refusesLaterReferenceWithFormatInNestedProperties() throws Exception {
        assertLaterChangeRefused(sig -> {
            addNestedProperties(sig, "late-id");
            sig.addDocument("#late", null, XMLCipher.SHA256, "late-id", null);
        }, "The ds:Reference with URI '#late' has no DataObjectFormat");
    }

    @Test
    void refusesLaterChangeOfSignedPropertiesReference() throws Exception {
        // Only removed from the DOM: SignedInfo still returns it
        assertLaterChangeRefused(sig -> {
            Element reference = sig.getSignedInfo().item(1).getElement();
            reference.getParentNode().removeChild(reference);
        }, "must have one SignedProperties reference, but has 0");
        assertLaterChangeRefused(sig -> sig.addDocument(sig.getSignedInfo().item(1).getURI(), null,
                XMLCipher.SHA256, null, XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES),
                "must have one SignedProperties reference, but has 2");
        assertLaterChangeRefused(sig -> sig.getSignedInfo().item(1).getElement()
                .setAttributeNS(null, "URI", "#other"), "does not point to the SignedProperties");
    }

    @Test
    void refusesLaterChangeOfSignedProperties() throws Exception {
        assertLaterChangeRefused(sig -> sig.getElement().removeChild(sig.getObjectItem(0).getElement()),
                "must have one SignedProperties, but has 0");
        assertLaterChangeRefused(sig -> sig.getElement().appendChild(
                sig.getObjectItem(0).getElement().cloneNode(true)), "must have one SignedProperties, but has 2");
    }

    @Test
    void acceptsLaterProcessorsThatAddNoDataReference() throws Exception {
        XMLSignature sig = newSignature();
        sig.addPreProcessor(builder().build());
        sig.addPreProcessor(signature -> { /* such as logging */ });
        sig.addPreProcessor(change(signature -> addNestedProperties(signature, "nested")));
        sig.addPreProcessor(change(signature -> {
            addObject(signature, "value", "text/plain", null);
            signature.addDocument("#value", null, XMLCipher.SHA256, "counter",
                    XAdESConstants.REFERENCE_TYPE_COUNTERSIGNED_SIGNATURE);
        }));
        sig.sign(keyPair.getPrivate());

        assertValid(sig.getElement());
    }

    @FunctionalInterface
    private interface Change {
        void apply(XMLSignature signature) throws Exception;
    }

    private static SignaturePreProcessor change(Change change) {
        return signature -> {
            try {
                change.apply(signature);
            } catch (Exception e) {
                throw new SignatureExtensionException("Test setup failed", e);
            }
        };
    }

    /** Asserts that signing fails, without a signature value, if a later pre-processor makes this change. */
    private static void assertLaterChangeRefused(Change change, String message) throws Exception {
        XMLSignature sig = newSignature();
        sig.addPreProcessor(builder().build());
        sig.addPreProcessor(change(change));

        SignatureExtensionException e = assertThrows(SignatureExtensionException.class,
                () -> sig.sign(keyPair.getPrivate()));

        assertTrue(e.getMessage().contains(message), e.getMessage());
        assertEquals(0, sig.getSignatureValue().length);
    }

    /** Adds properties that are not a direct child of a {@code ds:Object}, such as of another signature. */
    private static void addNestedProperties(XMLSignature sig, String referenceId) throws Exception {
        Document doc = sig.getElement().getOwnerDocument();
        SignedDataObjectProperties dataObjectProperties = new SignedDataObjectProperties(doc);
        dataObjectProperties.addDataObjectFormat(new DataObjectFormat(doc, referenceId, "text/xml", null));
        SignedProperties signedProperties = new SignedProperties(doc, "nested-properties");
        signedProperties.setSignedDataObjectProperties(dataObjectProperties);
        QualifyingProperties qualifyingProperties = new QualifyingProperties(doc, "#nested-signature");
        qualifyingProperties.setSignedProperties(signedProperties);
        Element wrapper = doc.createElementNS("urn:test", "t:Wrapper");
        wrapper.appendChild(qualifyingProperties.getElement());
        ObjectContainer object = new ObjectContainer(doc);
        object.appendChild(wrapper);
        sig.appendObject(object);
    }

    /** Asserts that the processor throws and leaves the document as it was. */
    private static void assertRefused(XMLSignature sig, XAdESSignatureProcessor.Builder builder, String message)
            throws Exception {
        Element root = sig.getElement().getOwnerDocument().getDocumentElement();
        String before = new String(serialize(root), StandardCharsets.UTF_8);

        SignatureExtensionException e = assertThrows(SignatureExtensionException.class,
                () -> builder.build().beforeSigning(sig));

        assertTrue(e.getMessage().contains(message), e.getMessage());
        assertEquals(before, new String(serialize(root), StandardCharsets.UTF_8));
    }

    private static XAdESSignatureProcessor.Builder builder() {
        return XAdESSignatureProcessor.builder(cert).withDefaultMimeType("text/xml");
    }

    private static NodeList properties(Element element, String localName) {
        return element.getElementsByTagNameNS(XAdESConstants.XADES_V132_NS, localName);
    }

    private static int count(Element element, String localName) {
        return properties(element, localName).getLength();
    }

    private static void addObject(XMLSignature sig, String id, String mimeType, String encoding) throws Exception {
        ObjectContainer object = new ObjectContainer(sig.getElement().getOwnerDocument());
        object.setId(id);
        object.setMimeType(mimeType);
        if (encoding != null) {
            object.setEncoding(encoding);
        }
        sig.appendObject(object);
    }

    private static void assertValid(Element signatureElement) throws Exception {
        XMLSignature signature = new XMLSignature(signatureElement, "");
        XAdESValidationResult result = new XAdESBBValidator().validate(signature, cert);
        assertTrue(result.isValid(), "violations: " + result.getViolations());
        assertTrue(signature.checkSignatureValue(cert));
    }

    private static Reference signedPropertiesReference(Element signatureElement) throws Exception {
        XMLSignature signature = new XMLSignature(signatureElement, "");
        for (int i = 0; i < signature.getSignedInfo().getLength(); i++) {
            Reference reference = signature.getSignedInfo().item(i);
            if (XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES.equals(reference.getType())) {
                return reference;
            }
        }
        throw new AssertionError("No SignedProperties reference");
    }

    /** Signs a document, writes and parses it, and returns the signature element. */
    private static Element signAndParse(XAdESSignatureProcessor.Builder builder) throws Exception {
        XMLSignature sig = newSignature();
        sig.addPreProcessor(builder.build());
        sig.sign(keyPair.getPrivate());

        byte[] signed = serialize(sig.getElement().getOwnerDocument().getDocumentElement());
        Document parsed = XMLUtils.read(new ByteArrayInputStream(signed), false);
        Element signature = (Element) parsed.getElementsByTagNameNS(
                Constants.SignatureSpecNS, Constants._TAG_SIGNATURE).item(0);
        assertFalse(signature.getAttribute("Id").isEmpty());
        return signature;
    }

    private static byte[] serialize(Element element) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        XMLUtils.outputDOM(element, bos);
        return bos.toByteArray();
    }

    private static XMLSignature newSignature() throws Exception {
        XMLSignature sig = newSignatureWithoutKeyInfo();
        sig.addKeyInfo(cert);
        return sig;
    }

    /** A signature in a new document, with one reference that covers the document. */
    private static XMLSignature newSignatureWithoutKeyInfo() throws Exception {
        Document doc = TestUtils.newDocument();
        Element root = doc.createElementNS(null, "Root");
        doc.appendChild(root);
        XMLSignature sig = new XMLSignature(doc, null, XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256,
                Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        root.appendChild(sig.getElement());
        Transforms transforms = new Transforms(doc);
        transforms.addTransform(Transforms.TRANSFORM_ENVELOPED_SIGNATURE);
        sig.addDocument("", transforms, XMLCipher.SHA256);
        return sig;
    }
}
