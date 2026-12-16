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
package org.apache.xml.security.test.dom.signature;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.util.Base64;
import java.util.Enumeration;
import java.util.List;

import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathFactory;

import org.apache.xml.security.Init;
import org.apache.xml.security.algorithms.MessageDigestAlgorithm;
import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.signature.Manifest;
import org.apache.xml.security.signature.ObjectContainer;
import org.apache.xml.security.signature.Reference;
import org.apache.xml.security.signature.SignedInfo;
import org.apache.xml.security.signature.VerifiedReference;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.signature.XMLSignatureException;
import org.apache.xml.security.signature.XMLSignatureDigestInput;
import org.apache.xml.security.signature.XMLSignatureInput;
import org.apache.xml.security.signature.reference.ReferenceData;
import org.apache.xml.security.signature.reference.ReferenceNodeSetData;
import org.apache.xml.security.test.XmlSecTestEnvironment;
import org.apache.xml.security.test.dom.DSNamespaceContext;
import org.apache.xml.security.test.dom.TestUtils;
import org.apache.xml.security.transforms.Transforms;
import org.apache.xml.security.transforms.params.XPath2FilterContainer;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.ElementProxy;
import org.apache.xml.security.utils.XMLUtils;
import org.apache.xml.security.utils.resolver.ResourceResolverContext;
import org.apache.xml.security.utils.resolver.ResourceResolverException;
import org.apache.xml.security.utils.resolver.ResourceResolverSpi;
import org.apache.xml.security.utils.resolver.implementations.ResolverXPointer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;


/**
 * Test a Signature and Validation, and check that we have access to the Element(s) that was
 * validated.
 */
class SignatureReferenceTest {

    public SignatureReferenceTest() throws Exception {
        Init.init();
        ElementProxy.setDefaultPrefix(Constants.SignatureSpecNS, "ds");
    }

    @Test
    void testSigningVerifyingReference() throws Throwable {
        Document doc = getOriginalDocument();
        XMLSignature signature = signDocument(doc);

        PublicKey pubKey = getPublicKey(XmlSecTestEnvironment.getTestKeyStore());
        assertTrue(signature.checkSignatureValue(pubKey));

        // Check the reference(s)
        SignedInfo signedInfo = signature.getSignedInfo();
        assertEquals(1, signedInfo.getLength());
        Reference reference = signedInfo.item(0);
        ReferenceData referenceData = reference.getReferenceData();
        assertNotNull(referenceData);
        assertTrue(referenceData instanceof ReferenceNodeSetData);

        // Test the cached Element
        Element referenceElement =
            (Element)((ReferenceNodeSetData)referenceData).iterator().next();
        assertNotNull(referenceElement);
        assertEquals("root", referenceElement.getLocalName());

        Element originalElement =
            (Element) doc.getElementsByTagNameNS("http://ns.example.org/", "root").item(0);
        assertNotNull(originalElement);
        assertEquals(referenceElement, originalElement);
    }

    /**
     * Test signing and verifying a document with a reference to a specific XPath expression.
     * For details see <a href="https://issues.apache.org/jira/browse/SANTUARIO-623">SANTUARIO-623</a> (Note the test file from the issue
     * was replaced and hashes recalculated.)
     * @param xpathValue the XPath expression  with the transformation <a href="http://www.w3.org/2002/06/xmldsig-filter2">mldsig-filter2</a>
     * @param expectedDigest the expected digest value
     * @throws Throwable if an error occurs
     */
    @ParameterizedTest
    @CsvSource({
        "//*[local-name()='ToBeSigned'], bZdn277uy+5m4tJ2xU03pY9dH11Hw9zrjp8M76rWdgU=",
        "//*[local-name()='ReallyToBeSigned'], PiON4xCpziq9v0XlV9wrDCQk3mqkHpZWM6fKPiyUVEY="})
    void testSigningTransformationReference(String xpathValue, String expectedDigest) throws Throwable {
        // given
        Document doc = TestUtils.getTestDocumentFromResource("input-santuario-623.xml");
        // configure the transformations and sign the document
        Transforms transforms = new Transforms(doc);
        transforms.addTransform(Transforms.TRANSFORM_ENVELOPED_SIGNATURE);
        transforms.addTransform(Transforms.TRANSFORM_C14N_WITH_COMMENTS);
        XPath2FilterContainer xpath = XPath2FilterContainer.newInstanceSubtract(doc, xpathValue);
        transforms.addTransform(Transforms.TRANSFORM_XPATH2FILTER, xpath.getElementPlusReturns());

        // when
        XMLSignature signature = signDocument(doc, transforms, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256);
        // then
        PublicKey pubKey = getPublicKey(XmlSecTestEnvironment.getTestKeyStore());
        assertTrue(signature.checkSignatureValue(pubKey));

        // Check the reference(s)
        SignedInfo signedInfo = signature.getSignedInfo();
        Reference reference = signedInfo.item(0);
        String value = Base64.getEncoder().encodeToString(reference.getDigestValue());

        assertEquals(1, signedInfo.getLength());
        assertEquals(expectedDigest, value);
    }

    // See SANTUARIO-465
    @Test
    void testNoReferenceChildren() throws ParserConfigurationException, XMLSecurityException {
        Document doc = TestUtils.newDocument();
        Element referenceElement = doc.createElementNS(Constants.SignatureSpecNS, "Reference");
        referenceElement.setAttributeNS(null, "URI", "#_12345");

        // No DigestMethod child
        try {
            new WrappedReference(referenceElement, "_54321", null);
            fail("Failure expected on no Reference DigestMethod child element");
        } catch (XMLSecurityException ex) {
            // ex.printStackTrace();
            // expected
        }

        // No DigestValue child
        try {
            Element digestMethod = doc.createElementNS(Constants.SignatureSpecNS, "DigestMethod");
            digestMethod.setAttributeNS(null, "Algorithm", DigestMethod.SHA1);
            referenceElement.appendChild(digestMethod);

            new WrappedReference(referenceElement, "_54321", null);
            fail("Failure expected on no Reference DigestValue child element");
        } catch (XMLSecurityException ex) {
            // expected
        }

        Element digestValue = doc.createElementNS(Constants.SignatureSpecNS, "DigestValue");
        digestValue.setTextContent("abcabc");
        referenceElement.appendChild(digestValue);

        new WrappedReference(referenceElement, "_54321", null);
    }

    @Test
    void testManifestReferences() throws Throwable {

        XPathFactory xpf = XPathFactory.newInstance();
        XPath xPath = xpf.newXPath();
        xPath.setNamespaceContext(new DSNamespaceContext());

        Document document = XMLUtils.readResource("at/iaik/ixsil/coreFeatures/signatures/manifestSignature.xml",
            getClass().getClassLoader(), false);

        String expression = "//dsig:Signature[1]";
        Element sigElement =
            (Element) xPath.evaluate(expression, document, XPathConstants.NODE);

        XMLSignature signatureToVerify = new XMLSignature(sigElement, "");

        KeyInfo ki = signatureToVerify.getKeyInfo();
        PublicKey publicKey = ki.getPublicKey();

        boolean signResult = signatureToVerify.checkSignatureValue(publicKey);
        assertTrue(signResult);

        List<VerifiedReference> verifiedReferences = signatureToVerify.getSignedInfo().getVerificationResults();
        assertEquals(verifiedReferences.size(), 1);
        assertEquals("#manifest", verifiedReferences.get(0).getUri());
        assertTrue(verifiedReferences.get(0).isValid());
        assertTrue(verifiedReferences.get(0).getManifestReferences().isEmpty());

        signatureToVerify = new XMLSignature(sigElement, "");
        signatureToVerify.addResourceResolver(new DummyResourceResolver());
        signatureToVerify.setFollowNestedManifests(true);

        signResult = signatureToVerify.checkSignatureValue(publicKey);
        assertFalse(signResult);

        verifiedReferences = signatureToVerify.getSignedInfo().getVerificationResults();
        assertEquals(verifiedReferences.size(), 1);
        assertEquals("#manifest", verifiedReferences.get(0).getUri());
        assertTrue(verifiedReferences.get(0).isValid());

        assertEquals(1, verifiedReferences.get(0).getManifestReferences().size());
        assertEquals("../samples/sampleXMLData.xml", verifiedReferences.get(0).getManifestReferences().get(0).getUri());
        assertFalse(verifiedReferences.get(0).getManifestReferences().get(0).isValid());
    }

    /**
     * A chain of nested ds:Manifests, each referencing the next, must be bounded
     * under secure validation rather than recursing until StackOverflowError.
     */
    @Test
    void testNestedManifestDepthIsBounded() throws Exception {
        int limit = Manifest.MAXIMUM_MANIFEST_DEPTH;
        int chain = limit + 5;

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        Document doc = TestUtils.newDocument();
        Element root = doc.createElementNS("http://example.org/", "Root");
        doc.appendChild(root);

        XMLSignature sig = new XMLSignature(doc, "", XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        root.appendChild(sig.getElement());

        Element data = doc.createElementNS("http://example.org/", "Data");
        data.setAttributeNS(null, "Id", "leaf");
        data.setIdAttributeNS(null, "Id", true);
        data.setTextContent("payload");
        root.appendChild(data);

        // Build the chain bottom-up; each nested reference is Type=#Manifest so it
        // is followed, except the deepest, which points at the leaf payload.
        String targetId = "leaf";
        String topId = null;
        for (int i = chain - 1; i >= 0; i--) {
            Manifest man = new Manifest(doc);
            String manId = "man" + i;
            man.setId(manId);
            String refType = "leaf".equals(targetId) ? null : Reference.MANIFEST_URI;
            man.addDocument("", "#" + targetId, null,
                MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256, null, refType);
            ObjectContainer obj = new ObjectContainer(doc);
            obj.appendChild(man.getElement());
            sig.appendObject(obj);
            man.generateDigestValues();
            man.getElement().setIdAttributeNS(null, "Id", true);
            targetId = manId;
            topId = manId;
        }

        sig.addDocument("#" + topId, null, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256,
            null, Reference.MANIFEST_URI);
        sig.sign(kp.getPrivate());

        XMLSignature toVerify = new XMLSignature(sig.getElement(), "", true); // secureValidation
        toVerify.setFollowNestedManifests(true);
        assertThrows(XMLSignatureException.class,
            () -> toVerify.checkSignatureValue(kp.getPublic()),
            "A nested-Manifest chain deeper than the limit must be rejected, not recurse unbounded");
    }


    /**
     * A nested Manifest referenced by several References is verified once, so References that each
     * point at the same nested Manifest at every level do not make the verification exponential.
     */
    @Test
    void testNestedManifestFanOut() throws Exception {
        XMLSignature sig = signManifestFanOut(Manifest.MAXIMUM_MANIFEST_DEPTH, 2);
        XMLSignature toVerify = new XMLSignature(sig.getElement(), "", true);
        toVerify.setFollowNestedManifests(true);
        assertTrue(assertTimeoutPreemptively(Duration.ofSeconds(60),
            () -> toVerify.checkSignatureValue(FAN_OUT_KEY)));

        // Every level still reports both References and the Manifest they point at
        List<VerifiedReference> results = toVerify.getSignedInfo().getVerificationResults();
        for (int level = 0; level < Manifest.MAXIMUM_MANIFEST_DEPTH; level++) {
            assertEquals(level == 0 ? 1 : 2, results.size());
            for (VerifiedReference result : results) {
                assertTrue(result.isValid());
                assertEquals(results.get(0).getManifestReferences(), result.getManifestReferences());
            }
            results = results.get(0).getManifestReferences();
        }
        assertEquals(1, results.size());
        assertTrue(results.get(0).getManifestReferences().isEmpty());
    }

    /**
     * An invalid nested Manifest makes the verification fail however many References point at it.
     */
    @Test
    void testNestedManifestFanOutWithInvalidLeaf() throws Exception {
        XMLSignature sig = signManifestFanOut(5, 2);
        Element leaf = sig.getElement().getOwnerDocument().getElementById("leaf");
        leaf.setTextContent("changed");

        XMLSignature toVerify = new XMLSignature(sig.getElement(), "", true);
        toVerify.setFollowNestedManifests(true);
        assertFalse(toVerify.checkSignatureValue(FAN_OUT_KEY));
    }

    private static final javax.crypto.SecretKey FAN_OUT_KEY =
        new javax.crypto.spec.SecretKeySpec("0123456789abcdef0123456789abcdef".getBytes(), "HmacSHA256");

    /**
     * Signs a chain of nested Manifests, depth deep, in which each Manifest has fanOut References
     * to the Manifest below it; the deepest Manifest references a payload element.
     */
    private static XMLSignature signManifestFanOut(int depth, int fanOut) throws Exception {
        Document doc = TestUtils.newDocument();
        Element root = doc.createElementNS("http://example.org/", "Root");
        doc.appendChild(root);

        XMLSignature sig = new XMLSignature(doc, "", XMLSignature.ALGO_ID_MAC_HMAC_SHA256);
        root.appendChild(sig.getElement());

        Element data = doc.createElementNS("http://example.org/", "Data");
        data.setAttributeNS(null, "Id", "leaf");
        data.setIdAttributeNS(null, "Id", true);
        data.setTextContent("payload");
        root.appendChild(data);

        String targetId = "leaf";
        for (int i = depth - 1; i >= 0; i--) {
            Manifest man = new Manifest(doc);
            String manId = "man" + i;
            man.setId(manId);
            boolean leafLevel = "leaf".equals(targetId);
            for (int j = 0; j < (leafLevel ? 1 : fanOut); j++) {
                man.addDocument("", "#" + targetId, null, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256,
                    null, leafLevel ? null : Reference.MANIFEST_URI);
            }
            ObjectContainer obj = new ObjectContainer(doc);
            obj.appendChild(man.getElement());
            sig.appendObject(obj);
            man.generateDigestValues();
            man.getElement().setIdAttributeNS(null, "Id", true);
            targetId = manId;
        }

        sig.addDocument("#" + targetId, null, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256,
            null, Reference.MANIFEST_URI);
        sig.sign(FAN_OUT_KEY);
        return sig;
    }

    private PublicKey getPublicKey(KeyStore keyStore) throws Exception {
        Enumeration<String> aliases = keyStore.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (keyStore.isKeyEntry(alias)) {
                return keyStore.getCertificate(alias).getPublicKey();
            }
        }
        return null;
    }

    private PrivateKey getPrivateKey(KeyStore keyStore) throws Exception {
        Enumeration<String> aliases = keyStore.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (keyStore.isKeyEntry(alias)) {
                return (PrivateKey) keyStore.getKey(alias, XmlSecTestEnvironment.TEST_KS_PASSWORD.toCharArray());
            }
        }
        return null;
    }

    private Document getOriginalDocument() throws Throwable {
        Document doc = TestUtils.newDocument();

        Element rootElement = doc.createElementNS("http://ns.example.org/", "root");
        rootElement.appendChild(doc.createTextNode("Hello World!"));
        doc.appendChild(rootElement);

        return doc;
    }

    private XMLSignature signDocument(Document doc) throws Throwable {
        Transforms transforms = new Transforms(doc);
        transforms.addTransform(Transforms.TRANSFORM_ENVELOPED_SIGNATURE);
        transforms.addTransform(Transforms.TRANSFORM_C14N_WITH_COMMENTS);

        return signDocument(doc, transforms, Constants.ALGO_ID_DIGEST_SHA1);
    }

    /**
     * Sign the document with the given transforms and reference digest algorithm. The signature
     * is created with a DSA key.
     * @param doc the document to sign
     * @param transforms the transforms to apply to the references before signing
     * @param referenceDigestAlgorithm the digest algorithm to use for the references
     * @return the signature object
     * @throws Throwable if an error occurs
     */
    private XMLSignature signDocument(Document doc, Transforms transforms, String referenceDigestAlgorithm) throws Throwable {
        XMLSignature sig = new XMLSignature(doc, "", XMLSignature.ALGO_ID_SIGNATURE_DSA);
        Element root = doc.getDocumentElement();
        root.appendChild(sig.getElement());

        sig.getSignedInfo().addResourceResolver(new ResolverXPointer());

        sig.addDocument("", transforms, referenceDigestAlgorithm);
        KeyStore keyStore = XmlSecTestEnvironment.getTestKeyStore();
        sig.addKeyInfo(getPublicKey(keyStore));
        sig.sign(getPrivateKey(keyStore));

        return sig;
    }

    private static class WrappedReference extends Reference {
        public WrappedReference(Element element, String baseURI, Manifest manifest) throws XMLSecurityException {
            super(element, baseURI, manifest);
        }
    }

    private static class DummyResourceResolver extends ResourceResolverSpi {

        @Override
        public XMLSignatureInput engineResolveURI(ResourceResolverContext context)
            throws ResourceResolverException {
            XMLSignatureInput result = new XMLSignatureDigestInput("xyz");

            result.setSourceURI(context.uriToResolve);

            return result;
        }

        @Override
        public boolean engineCanResolveURI(ResourceResolverContext context) {
            return context.uriToResolve.endsWith("sampleXMLData.xml");
        }

    }
}
