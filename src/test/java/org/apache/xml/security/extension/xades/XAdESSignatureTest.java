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


import org.apache.xml.security.algorithms.JCEMapper;
import org.apache.xml.security.algorithms.MessageDigestAlgorithm;
import org.apache.xml.security.algorithms.SignatureAlgorithm;
import org.apache.xml.security.c14n.Canonicalizer;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.signature.MissingResourceFailureException;
import org.apache.xml.security.signature.ObjectContainer;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.test.dom.DSNamespaceContext;
import org.apache.xml.security.test.dom.TestUtils;
import org.apache.xml.security.testutils.JDKTestUtils;
import org.apache.xml.security.transforms.Transforms;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.testutils.SelfSignedCertGenerator;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.w3c.dom.ls.LSResourceResolver;
import org.xml.sax.ErrorHandler;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;

import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.transform.Result;
import javax.xml.transform.Source;
import javax.xml.validation.Schema;
import javax.xml.validation.Validator;
import javax.xml.validation.ValidatorHandler;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests XAdES-B-B signing and structural validation using {@link XAdESSignatureProcessor}.
 * Certificates are generated programmatically; no external keystore files are required.
 */
class XAdESSignatureTest {

    static {
        if (!org.apache.xml.security.Init.isInitialized()) {
            org.apache.xml.security.Init.init();
        }
    }

    @BeforeAll
    static void setup() {
        Security.insertProviderAt(new org.apache.jcp.xml.dsig.internal.dom.XMLDSigRI(), 1);
    }

    // -----------------------------------------------------------------
    // Parametrised sign + verify tests
    // -----------------------------------------------------------------

    @ParameterizedTest(name = "{0}")
    @CsvSource({
            "RSA-2048,      SHA256withRSA,    http://www.w3.org/2001/04/xmldsig-more#rsa-sha256,     RSA,  2048",
            "ECDSA-256,     SHA256withECDSA,  http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256,   EC,   secp256r1",
            "ECDSA-384,     SHA384withECDSA,  http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384,   EC,   secp384r1",
            "ECDSA-521,     SHA512withECDSA,  http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512,   EC,   secp521r1",
            "EdDSA-Ed25519, Ed25519,          http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519,  EdDSA, Ed25519",
            "EdDSA-Ed448,   Ed448,            http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448,    EdDSA, Ed448"
    })
    void signAndVerify(String label,
                       String certSigAlgorithm,
                       String xmlSigAlgorithmURI,
                       String keyAlgorithm,
                       String keyParam) throws Exception {
        String jceAlgorithm = JCEMapper.translateURItoJCEID(xmlSigAlgorithmURI);
        Assumptions.assumeTrue(JDKTestUtils.isAlgorithmSupportedByJDK(jceAlgorithm),
                label + " not supported by this JDK");

        KeyPair keyPair = generateKeyPair(keyAlgorithm, keyParam);
        X509Certificate cert = generateSelfSignedCert(keyPair, certSigAlgorithm, "CN=" + label);

        byte[] signed = sign(keyPair.getPrivate(), cert, xmlSigAlgorithmURI);
        verify(signed);
    }

    // -----------------------------------------------------------------
    // Structural assertions
    // -----------------------------------------------------------------

    @Test
    void signedDocumentHasCorrectXAdESStructure() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=StructureTest");

        byte[] signed = sign(kp.getPrivate(), cert, XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        Document doc = parseDocument(signed);

        XPath xpath = newXPath();

        // 1. One QualifyingProperties element is present
        NodeList qpNodes = (NodeList) xpath.evaluate(
                "//xades132:QualifyingProperties", doc, XPathConstants.NODESET);
        assertEquals(1, qpNodes.getLength(), "Expected exactly one QualifyingProperties");

        // 2. QualifyingProperties/@Target == "#" + signature Id
        Element sigEl = findSignatureElement(doc, xpath);
        String sigId = sigEl.getAttribute("Id");
        assertFalse(sigId.isEmpty(), "Signature must have an Id attribute");
        String target = ((Element) qpNodes.item(0)).getAttribute("Target");
        assertEquals("#" + sigId, target, "QualifyingProperties/@Target must reference the signature Id");

        // 3. ds:Reference with @Type=SignedProperties exists and points to SignedProperties
        String spRef = (String) xpath.evaluate(
                "//ds:Reference[@Type='" + XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES + "']/@URI",
                doc, XPathConstants.STRING);
        assertFalse(spRef.isEmpty(), "No ds:Reference with SignedProperties type found");
        String spId = spRef.substring(1); // strip leading '#'
        Element spEl = findSignedPropertiesElement(doc, xpath);
        assertEquals(spId, spEl.getAttribute("Id"));

        // 4. SigningTime is present and parseable
        String signingTimeText = (String) xpath.evaluate(
                "//xades132:SigningTime", doc, XPathConstants.STRING);
        assertFalse(signingTimeText.isBlank(), "SigningTime must be present");
        OffsetDateTime signingTime = OffsetDateTime.parse(signingTimeText);
        assertNotNull(signingTime);

        // 5. CertDigest matches SHA-256 of the certificate
        String certDigestB64 = (String) xpath.evaluate(
                "//xades132:SigningCertificateV2/xades132:Cert/xades132:CertDigest/ds:DigestValue",
                doc, XPathConstants.STRING);
        assertFalse(certDigestB64.isBlank(), "CertDigest/DigestValue must be present");
        byte[] actualDigest = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
        byte[] reportedDigest = Base64.getDecoder().decode(certDigestB64.trim());
        assertTrue(Arrays.equals(actualDigest, reportedDigest),
                "CertDigest must match SHA-256 of the signing certificate");
    }

    // -----------------------------------------------------------------
    // XAdES-B-B validator tests
    // -----------------------------------------------------------------

    @Test
    void xadesBBValidatorReportsValidResult() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=ValidatorTest");

        byte[] signed = sign(kp.getPrivate(), cert, XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        Document doc = parseDocument(signed);

        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);

        XMLSignature sig = new XMLSignature(sigEl, "");
        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);

        assertTrue(result.isXAdESPresent(), "XAdES properties must be present");
        assertTrue(result.isValid(),
                "XAdES-B-B validation must pass; violations: " + result.getViolations());
        assertTrue(result.getViolations().isEmpty());
    }

    @Test
    void xadesBBValidatorDetectsWrongCertDigest() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=WrongDigestTest");

        byte[] signed = sign(kp.getPrivate(), cert, XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        Document doc = parseDocument(signed);

        // Use a different certificate for validation to trigger digest mismatch
        KeyPair otherKp = generateRsaKeyPair();
        X509Certificate otherCert = generateSelfSignedCert(otherKp, "SHA256withRSA", "CN=Other");

        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);
        XMLSignature sig = new XMLSignature(sigEl, "");

        XAdESValidationResult result = new XAdESBBValidator().validate(sig, otherCert);

        assertTrue(result.isXAdESPresent(), "XAdES properties must be present");
        assertFalse(result.isValid(), "Validation must fail when wrong certificate is provided");
        assertTrue(result.getViolations().stream()
                        .anyMatch(v -> v.contains("CertDigest")),
                "Violation must mention CertDigest; actual: " + result.getViolations());
    }

    @Test
    void nullSigningCertificateIsReportedAsViolation() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=NullCert");
        Document doc = signAndParse(kp, cert);
        Element sigEl = findSignatureElement(doc, newXPath());

        XAdESValidationResult result = new XAdESBBValidator().validate(new XMLSignature(sigEl, ""), null);
        assertTrue(result.isXAdESPresent());
        assertFalse(result.isValid(), "Certificate binding must not be silently skipped");
        assertViolation(result, "No signing certificate provided");
    }

    @Test
    void xadesBBValidatorReportsNotPresentForPlainXmldsig() throws Exception {
        // Sign without XAdES processor — no QualifyingProperties
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=NoXAdES");

        Document doc = TestUtils.newDocument();
        Element root = doc.createElementNS("", "Root");
        doc.appendChild(root);

        XMLSignature sig = new XMLSignature(doc, null,
                XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        root.appendChild(sig.getElement());
        sig.addDocument("", null, XMLCipher.SHA256);
        sig.addKeyInfo(cert);
        sig.sign(kp.getPrivate());

        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);

        assertFalse(result.isXAdESPresent(), "No XAdES should be reported for plain XMLDSig");
        assertFalse(result.isValid());
    }

    // -----------------------------------------------------------------
    // Negative test — tampered SignedProperties must fail verification
    // -----------------------------------------------------------------

    @Test
    void tamperedSignedPropertiesCausesVerificationFailure() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=TamperTest");

        byte[] signed = sign(kp.getPrivate(), cert, XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        Document doc = parseDocument(signed);

        // Tamper: change the SigningTime text
        XPath xpath = newXPath();
        Element signingTimeEl = (Element) xpath.evaluate(
                "//xades132:SigningTime", doc, XPathConstants.NODE);
        assertNotNull(signingTimeEl, "Need a SigningTime element to tamper");
        signingTimeEl.setTextContent("1970-01-01T00:00:00Z");

        Element sigEl = findSignatureElement(doc, xpath);
        assertFalse(new XAdESBBValidator().validate(new XMLSignature(sigEl, ""), cert).isValid(),
                "Tampered SignedProperties must fail XAdES validation");

        assertFalse(new XMLSignature(sigEl, "").checkSignatureValue(cert),
                "Tampered SignedProperties must cause verification failure");
    }

    // -----------------------------------------------------------------
    // Security — QualifyingProperties must be bound to the signature
    // -----------------------------------------------------------------

    @Test
    void forgedQualifyingPropertiesBeforeSignedOneIsRejected() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=ForgedQP");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);
        Element realQp = findQualifyingProperties(doc, xpath);

        // Unsigned forged block with valid Target and CertDigest, inserted in front of the real one
        Element forgedObject = forgeQualifyingPropertiesObject(realQp, "forged-sp");
        sigEl.insertBefore(forgedObject, realQp.getParentNode());

        XMLSignature sig = new XMLSignature(sigEl, "");
        XAdESUtils.registerSignedPropertiesId(sig);
        assertTrue(sig.checkSignatureValue(cert), "Core verification is unaffected by the unsigned ds:Object");

        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);
        assertTrue(result.isXAdESPresent());
        assertFalse(result.isValid(), "Forged QualifyingProperties must not validate");
        assertViolation(result, "Multiple xades132:QualifyingProperties");
    }

    @Test
    void replacedQualifyingPropertiesIsRejected() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=ReplacedQP");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);
        Element realQp = findQualifyingProperties(doc, xpath);

        Element realObject = (Element) realQp.getParentNode();
        sigEl.replaceChild(forgeQualifyingPropertiesObject(realQp, "forged-sp"), realObject);

        XAdESValidationResult result = new XAdESBBValidator().validate(new XMLSignature(sigEl, ""), cert);
        assertFalse(result.isValid());
        assertViolation(result, "does not point to SignedProperties Id");
    }

    @ParameterizedTest(name = "secureValidation={0}")
    @CsvSource({"true", "false"})
    void duplicateSignedPropertiesIdIsRejected(boolean secureValidation) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=DuplicateId");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);
        Element realQp = findQualifyingProperties(doc, xpath);
        Element realSp = (Element) xpath.evaluate("xades132:SignedProperties", realQp, XPathConstants.NODE);

        // Wrapping: move the signed block out of the signature, put a forged one with the same Id in
        Element realObject = (Element) realQp.getParentNode();
        Element forgedObject = forgeQualifyingPropertiesObject(realQp, realSp.getAttribute("Id"));
        doc.getDocumentElement().appendChild(realObject);
        sigEl.appendChild(forgedObject);

        XMLSignature sig = new XMLSignature(sigEl, "", secureValidation);
        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);
        assertTrue(result.isXAdESPresent());
        assertFalse(result.isValid(), "Duplicate-Id wrapping must not validate; violations: "
                + result.getViolations());
    }

    @ParameterizedTest(name = "secureValidation={0}")
    @CsvSource({"true", "false"})
    void coreVerificationWorksWithoutXAdESValidator(boolean secureValidation) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=CoreOnly");
        byte[] signed = sign(kp.getPrivate(), cert, XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);

        Document doc = parseDocument(signed);
        Element sigEl = findSignatureElement(doc, newXPath());
        XMLSignature unregistered = new XMLSignature(sigEl, "", secureValidation);
        assertThrows(MissingResourceFailureException.class, () -> unregistered.checkSignatureValue(cert));
        assertTrue(parseAndRegister(sigEl, secureValidation).checkSignatureValue(cert));

        doc = parseDocument(signed);
        ((Element) newXPath().evaluate("//xades132:SigningTime", doc, XPathConstants.NODE))
                .setTextContent("1970-01-01T00:00:00Z");
        sigEl = findSignatureElement(doc, newXPath());
        assertFalse(parseAndRegister(sigEl, secureValidation).checkSignatureValue(cert),
                "SignedProperties must be covered by core verification");
    }

    @ParameterizedTest(name = "coreVerificationFirst={0}")
    @CsvSource({"true", "false"})
    void validationAndCoreVerificationWorkInAnyOrder(boolean coreVerificationFirst) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=CallOrder");
        XMLSignature sig = new XMLSignature(findSignatureElement(signAndParse(kp, cert), newXPath()), "");

        if (coreVerificationFirst) {
            XAdESUtils.registerSignedPropertiesId(sig);
            assertTrue(sig.checkSignatureValue(cert));
        }
        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);
        assertTrue(result.isValid(), "violations: " + result.getViolations());
        assertTrue(sig.checkSignatureValue(cert));
    }

    @ParameterizedTest(name = "validator={0}")
    @CsvSource({"true", "false"})
    void onlyTheIdOfSignedPropertiesIsRegistered(boolean validator) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=IdRegistration");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);
        Element signedProps = findSignedPropertiesElement(doc, xpath);
        Element realQp = findQualifyingProperties(doc, xpath);

        // Not a child of a ds:Object of this signature
        doc.getDocumentElement().appendChild(forgeQualifyingPropertiesObject(realQp, "outside"));
        Element nested = doc.createElementNS("urn:test", "t:Wrapper");
        nested.appendChild(forgeQualifyingPropertiesObject(realQp, "nested"));
        realQp.getParentNode().appendChild(nested);

        String id = signedProps.getAttribute("Id");
        assertNull(doc.getElementById(id), "The Id must not be registered by the XML parser");
        XMLSignature sig = new XMLSignature(sigEl, "");
        assertNull(doc.getElementById(id), "XMLSignature must not know XAdES");
        if (validator) {
            new XAdESBBValidator().validate(sig, cert);
        } else {
            XAdESUtils.registerSignedPropertiesId(sig);
        }
        assertSame(signedProps, doc.getElementById(id));
        assertNull(doc.getElementById("outside"));
        assertNull(doc.getElementById("nested"));
    }

    @ParameterizedTest(name = "change={0}")
    @ValueSource(strings = {"second QualifyingProperties", "reference to other Id"})
    void validatorRegistersNothingIfTheChecksFail(String change) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=NoRegistration");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);
        Element signedProps = findSignedPropertiesElement(doc, xpath);
        if ("second QualifyingProperties".equals(change)) {
            sigEl.appendChild(forgeQualifyingPropertiesObject(findQualifyingProperties(doc, xpath), "forged"));
        } else {
            findSignedPropertiesReference(doc, xpath).setAttributeNS(null, "URI", "#other");
        }

        XAdESValidationResult result = new XAdESBBValidator().validate(new XMLSignature(sigEl, ""), cert);

        assertFalse(result.isValid());
        assertNull(doc.getElementById(signedProps.getAttribute("Id")));
        assertNull(doc.getElementById("forged"));
    }

    @ParameterizedTest(name = "secureValidation={0}")
    @CsvSource({"true", "false"})
    void signedPropertiesCannotTakeOverRegisteredId(boolean secureValidation) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=IdTakeover");
        Document doc = parseDocument(signIdReferencedContent(kp.getPrivate(), cert));
        XPath xpath = newXPath();
        Element content = findContentElement(doc, xpath);
        registerId(content);

        // The attacker gives SignedProperties the Id of the element the caller has registered
        findSignedPropertiesElement(doc, xpath).setAttributeNS(null, "Id", "content");
        findSignedPropertiesReference(doc, xpath).setAttributeNS(null, "URI", "#content");

        XMLSignature sig = new XMLSignature(findSignatureElement(doc, xpath), "", secureValidation);
        XAdESUtils.registerSignedPropertiesId(sig);
        assertSame(content, doc.getElementById("content"), "The helper must keep the caller's registration");
        XAdESValidationResult result = new XAdESBBValidator(secureValidation).validate(sig, cert);

        assertFalse(result.isValid());
        assertViolation(result, "is already registered for another element");
        assertSame(content, doc.getElementById("content"), "The caller's registration must be kept");
    }

    @Test
    void signedPropertiesReferenceToOtherElementIsRejected() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=OtherUri");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);

        String sigValueId = (String) xpath.evaluate("//ds:SignatureValue/@Id", doc, XPathConstants.STRING);
        assertFalse(sigValueId.isEmpty());
        findSignedPropertiesReference(doc, xpath).setAttributeNS(null, "URI", "#" + sigValueId);

        XAdESValidationResult result = new XAdESBBValidator().validate(new XMLSignature(sigEl, ""), cert);
        assertFalse(result.isValid());
        assertViolation(result, "does not point to SignedProperties Id");
    }

    @Test
    void violationMessagesAreSanitized() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=LogInjection");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);

        String longTail = "A".repeat(1000);
        findSignedPropertiesReference(doc, xpath)
                .setAttributeNS(null, "URI", "#x\r\nFORGED LOG LINE" + longTail);

        XAdESValidationResult result = new XAdESBBValidator().validate(new XMLSignature(sigEl, ""), cert);
        assertFalse(result.isValid());
        assertViolation(result, "does not point to SignedProperties Id");
        for (String violation : result.getViolations()) {
            assertTrue(violation.chars().noneMatch(c -> c < 0x20 || c >= 0x7F && c <= 0x9F),
                    "Control character in violation: " + violation);
            assertFalse(violation.contains(longTail), "Attacker-controlled value must be truncated");
        }
    }

    @Test
    void signatureIdInTargetViolationIsSanitized() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=TargetInjection");
        Document doc = signAndParse(kp, cert);
        Element sigEl = findSignatureElement(doc, newXPath());
        sigEl.setAttributeNS(null, "Id", "x\r\nFORGED\u2028LOG\u2029LINE");

        XAdESValidationResult result = new XAdESBBValidator().validate(new XMLSignature(sigEl, ""), cert);
        assertFalse(result.isValid());
        assertViolation(result, "does not match expected '#x??FORGED?LOG?LINE'");
    }

    @Test
    void mismatchedTargetIsRejected() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=WrongTarget");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        findQualifyingProperties(doc, xpath).setAttributeNS(null, "Target", "#other");

        XAdESValidationResult result = new XAdESBBValidator()
                .validate(new XMLSignature(findSignatureElement(doc, xpath), ""), cert);
        assertFalse(result.isValid());
        assertViolation(result, "QualifyingProperties/@Target '#other' does not match expected");
    }

    @ParameterizedTest(name = "referenceDeclaresXAdES={0}")
    @CsvSource({"true", "false"})
    void otherXAdESNamespaceIsNotRecognised(boolean referenceDeclaresXAdES) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=XAdES111");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element reference = findSignedPropertiesReference(doc, xpath);
        Element qp = findQualifyingProperties(doc, xpath);
        doc.renameNode(qp, "http://uri.etsi.org/01903/v1.1.1#", qp.getNodeName());
        if (!referenceDeclaresXAdES) {
            reference.setAttributeNS(null, "Type", "http://uri.etsi.org/01903/v1.1.1#SignedProperties");
        }

        XAdESValidationResult result = new XAdESBBValidator()
                .validate(new XMLSignature(findSignatureElement(doc, xpath), ""), cert);
        // SignedInfo is signed: if it declares XAdES, changing the namespace must not hide that
        assertEquals(referenceDeclaresXAdES, result.isXAdESPresent());
        assertFalse(result.isValid());
    }

    @Test
    void numberOfSchemaViolationsIsLimited() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=ManyErrors");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element unsigned = (Element) findQualifyingProperties(doc, xpath)
                .appendChild(doc.createElementNS(XAdESConstants.XADES_V132_NS, "xades132:UnsignedProperties"))
                .appendChild(doc.createElementNS(XAdESConstants.XADES_V132_NS, "xades132:UnsignedSignatureProperties"));
        for (int i = 0; i < 10_000; i++) {
            unsigned.appendChild(doc.createElementNS("urn:junk", "junk"));
        }

        XAdESValidationResult result = new XAdESBBValidator()
                .validate(new XMLSignature(findSignatureElement(doc, xpath), ""), cert);
        assertFalse(result.isValid());
        assertEquals(XAdESBBValidator.MAX_MESSAGES + 1, result.getViolations().size());
        assertEquals("Further XSD errors omitted", result.getViolations().get(XAdESBBValidator.MAX_MESSAGES));
    }

    @Test
    void schemaWarningsDoNotInvalidate() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=Warnings");
        XMLSignature sig = new XMLSignature(findSignatureElement(signAndParse(kp, cert), newXPath()), "");
        Schema schema = schemaReporting(handler -> {
            for (int i = 0; i < 1000; i++) {
                handler.warning(new SAXParseException("careful\nFORGED", null));
            }
        });

        XAdESValidationResult result = new XAdESBBValidator(true, schema).validate(sig, cert);
        assertTrue(result.isValid(), "violations: " + result.getViolations());
        assertEquals(XAdESBBValidator.MAX_MESSAGES + 1, result.getWarnings().size());
        assertEquals("XSD warning: careful?FORGED", result.getWarnings().get(0));
        assertThrows(UnsupportedOperationException.class, () -> result.getWarnings().clear());
    }

    @Test
    void unexpectedErrorIsReportedAsViolation() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=Unexpected");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Schema schema = schemaReporting(handler -> {
            throw new IllegalStateException("broken\nFORGED");
        });

        XAdESValidationResult result = new XAdESBBValidator(true, schema)
                .validate(new XMLSignature(findSignatureElement(doc, xpath), ""), cert);
        assertTrue(result.isXAdESPresent());
        assertFalse(result.isValid());
        assertViolation(result, "Unexpected error during XAdES validation: "
                + "java.lang.IllegalStateException: broken?FORGED");
    }

    @Test
    void resultDoesNotChangeWithTheListsItWasCreatedFrom() {
        List<String> violations = new ArrayList<>(List.of("violation"));
        XAdESValidationResult result = new XAdESValidationResult(true, violations);
        violations.clear();
        assertFalse(result.isValid());
        assertEquals(List.of("violation"), result.getViolations());
    }

    /** What {@link #schemaReporting} does instead of validating. */
    @FunctionalInterface
    private interface SchemaCheck {
        void run(ErrorHandler handler) throws SAXException;
    }

    private static Schema schemaReporting(SchemaCheck check) {
        return new Schema() {
            @Override
            public Validator newValidator() {
                return new Validator() {
                    private ErrorHandler errorHandler;

                    @Override
                    public void reset() {
                        errorHandler = null;
                    }

                    @Override
                    public void validate(Source source, Result result) throws SAXException {
                        check.run(errorHandler);
                    }

                    @Override
                    public void setErrorHandler(ErrorHandler errorHandler) {
                        this.errorHandler = errorHandler;
                    }

                    @Override
                    public ErrorHandler getErrorHandler() {
                        return errorHandler;
                    }

                    @Override
                    public void setResourceResolver(LSResourceResolver resourceResolver) {
                        // not needed
                    }

                    @Override
                    public LSResourceResolver getResourceResolver() {
                        return null;
                    }

                    @Override
                    public void setFeature(String name, boolean value) {
                        // accept secure processing
                    }
                };
            }

            @Override
            public ValidatorHandler newValidatorHandler() {
                throw new UnsupportedOperationException();
            }
        };
    }

    @Test
    void multipleSignedPropertiesReferencesAreRejected() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=MultipleRefs");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);

        Element spRef = findSignedPropertiesReference(doc, xpath);
        spRef.getParentNode().appendChild(spRef.cloneNode(true));

        XAdESValidationResult result = new XAdESBBValidator().validate(new XMLSignature(sigEl, ""), cert);
        assertFalse(result.isValid());
        assertViolation(result, "Multiple ds:Reference elements");
    }

    @ParameterizedTest(name = "wrapperNamespace={0}")
    @CsvSource(value = {"urn:test", "NULL"}, nullValues = "NULL")
    void nestedQualifyingPropertiesIsRejected(String wrapperNamespace) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=NestedQP");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);
        Element realQp = findQualifyingProperties(doc, xpath);

        // Downgrade attempt: hide the QualifyingProperties from the presence check
        Element object = (Element) realQp.getParentNode();
        Element wrapper = doc.createElementNS(wrapperNamespace, wrapperNamespace == null ? "Wrapper" : "t:Wrapper");
        object.replaceChild(wrapper, realQp);
        wrapper.appendChild(realQp);

        // Not done by XAdESUtils, as the element is not in its place
        registerId(findSignedPropertiesElement(doc, xpath));
        XMLSignature sig = new XMLSignature(sigEl, "");
        assertTrue(sig.checkSignatureValue(cert), "Core verification is unaffected by the unsigned wrapper");

        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);
        assertTrue(result.isXAdESPresent(), "SignedProperties reference in SignedInfo declares XAdES");
        assertFalse(result.isValid());
        assertViolation(result, "no xades132:QualifyingProperties found directly under");
    }

    @Test
    void qualifyingPropertiesObjectMovedOutsideSignatureIsRejected() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=MovedQP");
        Document doc = parseDocument(signIdReferencedContent(kp.getPrivate(), cert));
        XPath xpath = newXPath();
        registerId(findContentElement(doc, xpath));
        // Not done by XAdESUtils, as the element is not in its place
        registerId(findSignedPropertiesElement(doc, xpath));
        Element sigEl = findSignatureElement(doc, xpath);
        Element realQp = findQualifyingProperties(doc, xpath);

        // The content reference is Id-based, so the document root is not covered
        doc.getDocumentElement().appendChild(realQp.getParentNode());

        XMLSignature sig = new XMLSignature(sigEl, "");
        assertTrue(sig.checkSignatureValue(cert), "Core verification is unaffected by moving the ds:Object");

        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);
        assertTrue(result.isXAdESPresent());
        assertFalse(result.isValid());
        assertViolation(result, "no xades132:QualifyingProperties found directly under");
    }

    @Test
    void disallowedTransformOnSignedPropertiesReferenceIsRejected() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=BadTransform");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();

        // The builder refuses this transform, so add it to the signed document and sign again
        Element transforms = (Element) xpath.evaluate("ds:Transforms",
                findSignedPropertiesReference(doc, xpath), XPathConstants.NODE);
        Element enveloped = XMLUtils.createElementInSignatureSpace(doc, Constants._TAG_TRANSFORM);
        enveloped.setAttributeNS(null, Constants._ATT_ALGORITHM, Transforms.TRANSFORM_ENVELOPED_SIGNATURE);
        transforms.insertBefore(enveloped, transforms.getFirstChild());

        XMLSignature sig = resign(findSignatureElement(doc, xpath), kp.getPrivate());
        assertTrue(sig.checkSignatureValue(cert));

        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);
        assertFalse(result.isValid());
        assertViolation(result, "Disallowed transform");
    }

    @ParameterizedTest(name = "validatorSecureValidation={0}")
    @CsvSource({"true", "false"})
    void weakSignedPropertiesDigestIsRejectedUnderSecureValidation(boolean validatorSecureValidation)
            throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=WeakSpDigest");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);

        // Re-digest the SignedProperties reference with SHA-1; only the validator is exercised
        Element digestMethod = (Element) xpath.evaluate("ds:DigestMethod",
                findSignedPropertiesReference(doc, xpath), XPathConstants.NODE);
        digestMethod.setAttributeNS(null, Constants._ATT_ALGORITHM, MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1);
        XMLSignature weakSig = parseAndRegister(sigEl, false);
        for (int i = 0; i < weakSig.getSignedInfo().getLength(); i++) {
            if (XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES.equals(weakSig.getSignedInfo().item(i).getType())) {
                weakSig.getSignedInfo().item(i).generateDigestValue();
            }
        }

        XAdESValidationResult result = new XAdESBBValidator(validatorSecureValidation)
                .validate(new XMLSignature(sigEl, "", false), cert);
        if (validatorSecureValidation) {
            assertFalse(result.isValid(), "SHA-1 SignedProperties digest must be rejected");
            assertViolation(result, "SignedProperties reference uses a weak or disallowed digest algorithm");
        } else {
            assertTrue(result.isValid(), "violations: " + result.getViolations());
        }
    }

    @ParameterizedTest(name = "validatorSecureValidation={0}")
    @CsvSource({"true", "false"})
    void emptySignedPropertiesDigestAlgorithmIsReportedAsViolation(boolean validatorSecureValidation)
            throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=EmptySpDigest");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);

        Element digestMethod = (Element) xpath.evaluate("ds:DigestMethod",
                findSignedPropertiesReference(doc, xpath), XPathConstants.NODE);
        digestMethod.setAttributeNS(null, Constants._ATT_ALGORITHM, "");

        XAdESValidationResult result = new XAdESBBValidator(validatorSecureValidation)
                .validate(new XMLSignature(sigEl, ""), cert);
        assertFalse(result.isValid());
        assertViolation(result, "SignedProperties reference has no ds:DigestMethod/@Algorithm");
    }

    @Test
    void tamperedSigningTimeIsRejectedWithoutCoreVerification() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=TamperNoCore");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);

        Element signingTimeEl = (Element) xpath.evaluate("//xades132:SigningTime", doc, XPathConstants.NODE);
        signingTimeEl.setTextContent("1970-01-01T00:00:00Z");

        XAdESValidationResult result = new XAdESBBValidator().validate(new XMLSignature(sigEl, ""), cert);
        assertFalse(result.isValid());
        assertViolation(result, "digest does not verify");
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"SigningCertificate", "SignatureProductionPlace", "SignerRole"})
    void deprecatedPropertyNeedsLegacyOption(String property) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=Deprecated");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element v2 = (Element) xpath.evaluate("//xades132:SigningCertificateV2", doc, XPathConstants.NODE);
        if ("SigningCertificate".equals(property)) {
            v2.getParentNode().replaceChild(createSigningCertificateV1(v2, cert), v2);
        } else {
            Element deprecated = doc.createElementNS(XAdESConstants.XADES_V132_NS, "xades132:" + property);
            if ("SignerRole".equals(property)) {
                deprecated.appendChild(doc.createElementNS(XAdESConstants.XADES_V132_NS, "xades132:ClaimedRoles"))
                        .appendChild(doc.createElementNS(XAdESConstants.XADES_V132_NS, "xades132:ClaimedRole"));
            }
            v2.getParentNode().appendChild(deprecated);
        }
        XMLSignature sig = resign(findSignatureElement(doc, xpath), kp.getPrivate());
        assertTrue(sig.checkSignatureValue(cert));

        XAdESBBValidator validator = new XAdESBBValidator();
        XAdESBBValidator legacyValidator = validator.withAllowLegacyProperties(true);
        assertViolation(validator.validate(sig, cert), "Deprecated property " + property + " is not allowed");
        XAdESValidationResult result = legacyValidator.validate(sig, cert);
        assertTrue(result.isValid(), "violations: " + result.getViolations());
        assertFalse(legacyValidator.withAllowLegacyProperties(false).validate(sig, cert).isValid());

        // The option does not relax the certificate digest check
        X509Certificate otherCert = generateSelfSignedCert(generateRsaKeyPair(), "SHA256withRSA", "CN=Other");
        assertViolation(legacyValidator.validate(sig, otherCert), "CertDigest does not match");
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', value = {
            "//xades132:SigningTime                | Mandatory property SigningTime is missing",
            "//xades132:SigningCertificateV2       | Mandatory property SigningCertificateV2 is missing",
            "//xades132:SignedDataObjectProperties | must have exactly one DataObjectFormat, but has 0",
            "//xades132:DataObjectFormat           | must have exactly one DataObjectFormat, but has 0",
            "//xades132:MimeType                   | has no MimeType",
            "//ds:X509Certificate                  | ds:KeyInfo/ds:X509Data does not contain the signing certificate",
            "//ds:KeyInfo                          | ds:KeyInfo/ds:X509Data does not contain the signing certificate"
    })
    void missingMandatoryElementIsRejected(String path, String violation) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=Missing");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element element = (Element) xpath.evaluate(path, doc, XPathConstants.NODE);
        element.getParentNode().removeChild(element);

        XMLSignature sig = resign(findSignatureElement(doc, xpath), kp.getPrivate());
        assertTrue(sig.checkSignatureValue(cert), "Core verification does not need the element");
        for (boolean legacy : new boolean[] {false, true}) {
            assertViolation(new XAdESBBValidator().withAllowLegacyProperties(legacy).validate(sig, cert), violation);
        }
    }

    @Test
    void blankMimeTypeIsRejected() throws Exception {
        assertDataObjectViolation("has no MimeType", (doc, format, reference) ->
                format.getFirstChild().setTextContent(" \n"));
    }

    @Test
    void duplicateDataObjectFormatIsRejected() throws Exception {
        assertDataObjectViolation("must have exactly one DataObjectFormat, but has 2", (doc, format, reference) ->
                format.getParentNode().appendChild(format.cloneNode(true)));
    }

    // The SignedProperties reference has no Id: "#" and "#null" must not match it
    @ParameterizedTest
    @ValueSource(strings = {"#other", "#", "#null", ""})
    void danglingDataObjectFormatIsRejected(String target) throws Exception {
        assertDataObjectViolation("'" + target + "' does not name a ds:Reference", (doc, format, reference) -> {
            Element other = (Element) format.cloneNode(true);
            other.setAttributeNS(null, "ObjectReference", target);
            format.getParentNode().appendChild(other);
        });
    }

    @Test
    void duplicateReferenceIdIsRejected() throws Exception {
        assertDataObjectViolation("More than one ds:Reference has the Id", (doc, format, reference) ->
                reference.getParentNode().insertBefore(reference.cloneNode(true), reference));
    }

    @Test
    void referenceWithoutIdIsRejected() throws Exception {
        assertDataObjectViolation("has no Id", (doc, format, reference) -> {
            Element other = (Element) reference.cloneNode(true);
            other.removeAttributeNS(null, "Id");
            reference.getParentNode().insertBefore(other, reference);
        });
    }

    @Test
    void signatureOfOnlySignedPropertiesIsRejected() throws Exception {
        assertDataObjectViolation("covers nothing but its own SignedProperties", (doc, format, reference) -> {
            reference.getParentNode().removeChild(reference);
            format.getParentNode().removeChild(format);
        });
    }

    @Test
    void numberOfDataObjectViolationsIsLimited() throws Exception {
        XAdESValidationResult result = assertDataObjectViolation("Further data object violations omitted",
                (doc, format, reference) -> {
                    for (int i = 0; i < 1000; i++) {
                        Element other = (Element) format.cloneNode(true);
                        other.setAttributeNS(null, "ObjectReference", "#other" + i);
                        format.getParentNode().appendChild(other);
                    }
                });
        assertEquals(XAdESBBValidator.MAX_MESSAGES + 1, result.getViolations().size());
    }

    @Test
    void qualifyingPropertiesReferenceIsRejected() throws Exception {
        assertDataObjectViolation("QualifyingPropertiesReference is not allowed", (doc, format, reference) -> {
            Element qp = findQualifyingProperties(doc, newXPath());
            Element object = (Element) qp.getParentNode().cloneNode(false);
            object.appendChild(doc.createElementNS(
                    XAdESConstants.XADES_V132_NS, "xades132:QualifyingPropertiesReference"));
            qp.getParentNode().getParentNode().appendChild(object);
        });
    }

    /** A change to the signed document, given its DataObjectFormat and the ds:Reference that belongs to it. */
    @FunctionalInterface
    private interface DataObjectChange {
        void apply(Document doc, Element format, Element reference) throws Exception;
    }

    /** Makes the change, signs again, and asserts that only the XAdES validation objects to it. */
    private XAdESValidationResult assertDataObjectViolation(String violation, DataObjectChange change)
            throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=DataObject");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        change.apply(doc,
                (Element) xpath.evaluate("//xades132:DataObjectFormat", doc, XPathConstants.NODE),
                (Element) xpath.evaluate("//ds:SignedInfo/ds:Reference[1]", doc, XPathConstants.NODE));

        XMLSignature sig = resign(findSignatureElement(doc, xpath), kp.getPrivate());
        assertTrue(sig.checkSignatureValue(cert));
        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);
        assertFalse(result.isValid());
        assertViolation(result, violation);
        return result;
    }

    @Test
    void bothSigningCertificateVersionsAreRejected() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=BothSigningCerts");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element v2 = (Element) xpath.evaluate("//xades132:SigningCertificateV2", doc, XPathConstants.NODE);
        v2.getParentNode().insertBefore(createSigningCertificateV1(v2, cert), v2);

        XMLSignature sig = resign(findSignatureElement(doc, xpath), kp.getPrivate());
        assertTrue(sig.checkSignatureValue(cert));
        XAdESValidationResult result = new XAdESBBValidator().withAllowLegacyProperties(true).validate(sig, cert);
        assertFalse(result.isValid());
        assertViolation(result, "Both SigningCertificate and SigningCertificateV2 present");
    }

    /** Creates the deprecated {@code SigningCertificate}, for which {@code IssuerSerial} is mandatory. */
    private Element createSigningCertificateV1(Element v2, X509Certificate cert) throws Exception {
        Document doc = v2.getOwnerDocument();
        Element v1 = (Element) doc.renameNode(v2.cloneNode(true), XAdESConstants.XADES_V132_NS,
                v2.getPrefix() + ":" + XAdESConstants.TAG_SIGNING_CERTIFICATE);
        Element issuerSerial = doc.createElementNS(XAdESConstants.XADES_V132_NS, v2.getPrefix() + ":IssuerSerial");
        Element issuer = XMLUtils.createElementInSignatureSpace(doc, Constants._TAG_X509ISSUERNAME);
        issuer.setTextContent(cert.getIssuerX500Principal().getName());
        issuerSerial.appendChild(issuer);
        Element serial = XMLUtils.createElementInSignatureSpace(doc, Constants._TAG_X509SERIALNUMBER);
        serial.setTextContent(cert.getSerialNumber().toString());
        issuerSerial.appendChild(serial);
        ((Element) newXPath().evaluate("xades132:Cert", v1, XPathConstants.NODE)).appendChild(issuerSerial);
        return v1;
    }

    @Test
    void certDigestWithLineBreaksIsAccepted() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=WrappedDigest");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);

        Element digestValue = (Element) xpath.evaluate(
                "//xades132:SigningCertificateV2/xades132:Cert/xades132:CertDigest/ds:DigestValue",
                doc, XPathConstants.NODE);
        String b64 = digestValue.getTextContent().trim();
        digestValue.setTextContent(b64.substring(0, 20) + "\r\n\t " + b64.substring(20));

        XMLSignature sig = resign(sigEl, kp.getPrivate());
        assertTrue(sig.checkSignatureValue(cert));
        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);
        assertTrue(result.isValid(), "violations: " + result.getViolations());
    }

    @Test
    void certDigestWithNonBase64CharactersIsRejected() throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=JunkDigest");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);

        Element digestValue = (Element) xpath.evaluate(
                "//xades132:SigningCertificateV2/xades132:Cert/xades132:CertDigest/ds:DigestValue",
                doc, XPathConstants.NODE);
        String b64 = digestValue.getTextContent().trim();
        digestValue.setTextContent(b64.substring(0, 20) + "*" + b64.substring(20));

        XAdESValidationResult result = new XAdESBBValidator().validate(resign(sigEl, kp.getPrivate()), cert);
        assertFalse(result.isValid());
        assertViolation(result, "CertDigest/ds:DigestValue is not valid Base64");
    }

    @ParameterizedTest(name = "quote={0}")
    @CsvSource(value = {"'", "\""}, quoteCharacter = '`')
    void xpointerIdReferenceToSignedPropertiesIsAccepted(String quote) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=XPointerUri");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element sigEl = findSignatureElement(doc, xpath);

        // Only the validator is exercised: SignatureValue no longer matches the edited SignedInfo
        Element spRef = findSignedPropertiesReference(doc, xpath);
        String id = spRef.getAttribute("URI").substring(1);
        spRef.setAttributeNS(null, "URI", "#xpointer(id(" + quote + id + quote + "))");

        XAdESValidationResult result = new XAdESBBValidator().validate(new XMLSignature(sigEl, ""), cert);
        assertTrue(result.isValid(), "violations: " + result.getViolations());
    }

    private Document signAndParse(KeyPair kp, X509Certificate cert) throws Exception {
        byte[] signed = sign(kp.getPrivate(), cert, XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256);
        Document doc = parseDocument(signed);
        return doc;
    }

    private static XMLSignature parseAndRegister(Element sigEl, boolean secureValidation) throws Exception {
        XMLSignature sig = new XMLSignature(sigEl, "", secureValidation);
        XAdESUtils.registerSignedPropertiesId(sig);
        return sig;
    }

    /** Re-signs an edited, parsed signature in place and returns a freshly parsed instance. */
    private XMLSignature resign(Element sigEl, PrivateKey privateKey) throws Exception {
        XMLSignature sig = parseAndRegister(sigEl, true);
        // Parsed references are created lazily; sign() expects them to exist
        for (int i = 0; i < sig.getSignedInfo().getLength(); i++) {
            sig.getSignedInfo().item(i);
        }
        sig.sign(privateKey);
        return new XMLSignature(sigEl, "");
    }

    private Element findQualifyingProperties(Document doc, XPath xpath) throws Exception {
        Element qp = (Element) xpath.evaluate("//xades132:QualifyingProperties", doc, XPathConstants.NODE);
        assertNotNull(qp, "QualifyingProperties must be present");
        return qp;
    }

    private Element findSignedPropertiesReference(Document doc, XPath xpath) throws Exception {
        Element ref = (Element) xpath.evaluate(
                "//ds:Reference[@Type='" + XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES + "']",
                doc, XPathConstants.NODE);
        assertNotNull(ref, "SignedProperties reference must be present");
        return ref;
    }

    /**
     * Builds a {@code ds:Object} holding a copy of {@code realQp} with the given
     * SignedProperties Id and an attacker-chosen SigningTime. Target and CertDigest are
     * kept, as an attacker can compute them from public data.
     */
    private Element forgeQualifyingPropertiesObject(Element realQp, String signedPropertiesId) throws Exception {
        Document doc = realQp.getOwnerDocument();
        XPath xpath = newXPath();
        Element forgedQp = (Element) realQp.cloneNode(true);
        Element forgedSp = (Element) xpath.evaluate("xades132:SignedProperties", forgedQp, XPathConstants.NODE);
        forgedSp.setAttributeNS(null, "Id", signedPropertiesId);
        Element signingTime = (Element) xpath.evaluate(".//xades132:SigningTime", forgedSp, XPathConstants.NODE);
        signingTime.setTextContent("2001-01-01T00:00:00Z");

        Element object = XMLUtils.createElementInSignatureSpace(doc, Constants._TAG_OBJECT);
        object.appendChild(forgedQp);
        return object;
    }

    private static void assertViolation(XAdESValidationResult result, String expectedFragment) {
        assertTrue(result.getViolations().stream().anyMatch(v -> v.contains(expectedFragment)),
                "Expected violation containing '" + expectedFragment + "'; actual: " + result.getViolations());
    }

    // -----------------------------------------------------------------
    // Helpers — signing
    // -----------------------------------------------------------------

    private byte[] sign(PrivateKey privateKey, X509Certificate cert,
                        String xmlSigAlgorithmURI) throws Exception {
        Document doc = TestUtils.newDocument();
        Element root = doc.createElementNS("", "RootElement");
        doc.appendChild(root);
        root.appendChild(doc.createTextNode("Content to sign"));

        Element c14nEl = XMLUtils.createElementInSignatureSpace(
                doc, Constants._TAG_CANONICALIZATIONMETHOD);
        c14nEl.setAttributeNS(null, Constants._ATT_ALGORITHM,
                Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);

        SignatureAlgorithm sigAlg = new SignatureAlgorithm(doc, xmlSigAlgorithmURI);
        XMLSignature sig = new XMLSignature(doc, null, sigAlg.getElement(), c14nEl);
        root.appendChild(sig.getElement());

        Transforms transforms = new Transforms(doc);
        transforms.addTransform(Transforms.TRANSFORM_ENVELOPED_SIGNATURE);
        transforms.addTransform(Transforms.TRANSFORM_C14N_WITH_COMMENTS);
        sig.addDocument("", transforms, XMLCipher.SHA256);
        sig.addKeyInfo(cert);

        sig.addPreProcessor(XAdESSignatureProcessor.builder(cert)
                .withDefaultMimeType("text/xml")
                .addReferenceTransformAlgorithm(Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS)
                .build());

        sig.sign(privateKey);

        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        XMLUtils.outputDOM(doc.getDocumentElement(), bos);
        return bos.toByteArray();
    }

    /** Signs a {@code Content} element by Id reference, leaving the rest of the document uncovered. */
    private byte[] signIdReferencedContent(PrivateKey privateKey, X509Certificate cert) throws Exception {
        Document doc = TestUtils.newDocument();
        Element root = doc.createElementNS("", "RootElement");
        doc.appendChild(root);
        Element content = doc.createElementNS("", "Content");
        content.setAttributeNS(null, "Id", "content");
        content.setIdAttributeNS(null, "Id", true);
        content.appendChild(doc.createTextNode("Content to sign"));
        root.appendChild(content);

        XMLSignature sig = new XMLSignature(doc, null, XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256,
                Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        root.appendChild(sig.getElement());

        Transforms transforms = new Transforms(doc);
        transforms.addTransform(Transforms.TRANSFORM_C14N_EXCL_OMIT_COMMENTS);
        sig.addDocument("#content", transforms, XMLCipher.SHA256);
        sig.addKeyInfo(cert);
        sig.addPreProcessor(XAdESSignatureProcessor.builder(cert)
                .withDefaultMimeType("text/xml")
                .addReferenceTransformAlgorithm(Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS)
                .build());
        sig.sign(privateKey);

        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        XMLUtils.outputDOM(doc.getDocumentElement(), bos);
        return bos.toByteArray();
    }

    // -----------------------------------------------------------------
    // JSR-105 (javax.xml.crypto.dsig) verification
    // -----------------------------------------------------------------

    /** The standard JSR-105 way: the caller registers the Id on the context, without the helper. */
    @ParameterizedTest(name = "provider={0}")
    @ValueSource(strings = {"ApacheXMLDSig", "XMLDSig"})
    void jcpVerifiesWithIdRegisteredOnContext(String provider) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=JcpContextId");
        Document doc = parseWithRegisteredContent(signIdReferencedContent(kp.getPrivate(), cert));
        XPath xpath = newXPath();

        DOMValidateContext context = new DOMValidateContext(cert.getPublicKey(), findSignatureElement(doc, xpath));
        context.setIdAttributeNS(findSignedPropertiesElement(doc, xpath), null, "Id");
        assertTrue(factory(provider).unmarshalXMLSignature(context).validate(context));
    }

    @ParameterizedTest(name = "provider={0}, secureValidation={1}")
    @CsvSource({"ApacheXMLDSig,true", "ApacheXMLDSig,false", "XMLDSig,true", "XMLDSig,false"})
    void jcpVerifiesWithHelper(String provider, boolean secureValidation) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=JcpHelper");
        byte[] signed = signIdReferencedContent(kp.getPrivate(), cert);

        assertTrue(verifyWithHelper(factory(provider), parseWithRegisteredContent(signed), cert, secureValidation));

        Document doc = parseWithRegisteredContent(signed);
        ((Element) newXPath().evaluate("//xades132:SigningTime", doc, XPathConstants.NODE))
                .setTextContent("1970-01-01T00:00:00Z");
        assertFalse(verifyWithHelper(factory(provider), doc, cert, secureValidation),
                "SignedProperties must be covered");

        doc = parseWithRegisteredContent(signed);
        findContentElement(doc, newXPath()).setTextContent("tampered");
        assertFalse(verifyWithHelper(factory(provider), doc, cert, secureValidation), "Content must be covered");
    }

    @ParameterizedTest(name = "provider={0}")
    @ValueSource(strings = {"ApacheXMLDSig", "XMLDSig"})
    void helperIgnoresSignatureWithoutXAdES(String provider) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=PlainHelper");
        Document doc = TestUtils.newDocument();
        doc.appendChild(doc.createElementNS("", "RootElement"));
        XMLSignature sig = new XMLSignature(doc, null, XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256,
                Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        doc.getDocumentElement().appendChild(sig.getElement());
        ObjectContainer object = new ObjectContainer(doc);
        object.setId("object");
        object.appendChild(doc.createTextNode("text"));
        object.appendChild(doc.createElementNS(null, "Other"));
        sig.appendObject(object);
        sig.addDocument("#object", null, XMLCipher.SHA256);
        sig.sign(kp.getPrivate());

        assertTrue(verifyWithHelper(factory(provider), parseDocument(serialize(doc)), cert, true));
    }

    @ParameterizedTest(name = "provider={0}")
    @ValueSource(strings = {"ApacheXMLDSig", "XMLDSig"})
    void helperRegistersOnlyTheIdOfSignedProperties(String provider) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=HelperIdRegistration");
        Document doc = signAndParse(kp, cert);
        XPath xpath = newXPath();
        Element signedProps = findSignedPropertiesElement(doc, xpath);
        Element realQp = findQualifyingProperties(doc, xpath);
        doc.getDocumentElement().appendChild(forgeQualifyingPropertiesObject(realQp, "outside"));
        Element nested = doc.createElementNS("urn:test", "t:Wrapper");
        nested.appendChild(forgeQualifyingPropertiesObject(realQp, "nested"));
        realQp.getParentNode().appendChild(nested);

        XAdESUtils.registerSignedPropertiesId(factory(provider).unmarshalXMLSignature(
                new DOMValidateContext(cert.getPublicKey(), findSignatureElement(doc, xpath))));

        assertSame(signedProps, doc.getElementById(signedProps.getAttribute("Id")));
        assertNull(doc.getElementById("outside"));
        assertNull(doc.getElementById("nested"));
    }

    @ParameterizedTest(name = "provider={0}, secureValidation={1}")
    @CsvSource({"ApacheXMLDSig,true", "ApacheXMLDSig,false", "XMLDSig,true", "XMLDSig,false"})
    void helperCannotTakeOverRegisteredId(String provider, boolean secureValidation) throws Exception {
        KeyPair kp = generateRsaKeyPair();
        X509Certificate cert = generateSelfSignedCert(kp, "SHA256withRSA", "CN=HelperIdTakeover");
        Document doc = parseWithRegisteredContent(signIdReferencedContent(kp.getPrivate(), cert));
        XPath xpath = newXPath();
        findSignedPropertiesElement(doc, xpath).setAttributeNS(null, "Id", "content");
        findSignedPropertiesReference(doc, xpath).setAttributeNS(null, "URI", "#content");

        assertFalse(verifyWithHelper(factory(provider), doc, cert, secureValidation));
        assertSame(findContentElement(doc, xpath), doc.getElementById("content"),
                "The caller's registration must be kept");
    }

    private Document parseWithRegisteredContent(byte[] signed) throws Exception {
        Document doc = parseDocument(signed);
        registerId(findContentElement(doc, newXPath()));
        return doc;
    }

    /** Verifies as documented for {@link XAdESUtils#registerSignedPropertiesId(javax.xml.crypto.dsig.XMLSignature)}. */
    private boolean verifyWithHelper(XMLSignatureFactory factory, Document doc, X509Certificate cert,
                                     boolean secureValidation) throws Exception {
        DOMValidateContext context =
                new DOMValidateContext(cert.getPublicKey(), findSignatureElement(doc, newXPath()));
        // The property of this library and the one of the JDK
        context.setProperty("org.apache.jcp.xml.dsig.secureValidation", secureValidation);
        context.setProperty("org.jcp.xml.dsig.secureValidation", secureValidation);
        javax.xml.crypto.dsig.XMLSignature signature = factory.unmarshalXMLSignature(context);
        XAdESUtils.registerSignedPropertiesId(signature);
        return signature.validate(context);
    }

    /** {@code ApacheXMLDSig} is the provider of this library, {@code XMLDSig} the one of the JDK. */
    private static XMLSignatureFactory factory(String providerName) {
        Provider provider = "ApacheXMLDSig".equals(providerName)
                ? new org.apache.jcp.xml.dsig.internal.dom.XMLDSigRI() : Security.getProvider(providerName);
        Assumptions.assumeTrue(provider != null, "No provider " + providerName + " in this JDK");
        return XMLSignatureFactory.getInstance("DOM", provider);
    }

    private static byte[] serialize(Document doc) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        XMLUtils.outputDOM(doc.getDocumentElement(), bos);
        return bos.toByteArray();
    }

    // -----------------------------------------------------------------
    // Helpers — verification
    // -----------------------------------------------------------------

    private void verify(byte[] signedXml) throws Exception {
        Document doc = parseDocument(signedXml);
        Element sigEl = findSignatureElement(doc, newXPath());
        XMLSignature signature = new XMLSignature(sigEl, "");

        KeyInfo ki = signature.getKeyInfo();
        assertNotNull(ki, "No KeyInfo in signature");
        X509Certificate cert = ki.getX509Certificate();
        assertNotNull(cert, "No certificate in KeyInfo");

        XAdESValidationResult result = new XAdESBBValidator().validate(signature, cert);
        assertTrue(result.isValid(), "violations: " + result.getViolations());
        assertTrue(signature.checkSignatureValue(cert), "Signature verification must succeed");
    }

    /** Registers the Id of one specific element, as a caller does for its own signed elements. */
    private static void registerId(Element element) {
        element.setIdAttributeNS(null, "Id", true);
    }

    private Element findSignedPropertiesElement(Document doc, XPath xpath) throws Exception {
        Element sp = (Element) xpath.evaluate("//xades132:SignedProperties", doc, XPathConstants.NODE);
        assertNotNull(sp, "SignedProperties must be present");
        return sp;
    }

    private Element findContentElement(Document doc, XPath xpath) throws Exception {
        Element content = (Element) xpath.evaluate("//Content", doc, XPathConstants.NODE);
        assertNotNull(content, "Content must be present");
        return content;
    }

    private Element findSignatureElement(Document doc, XPath xpath) throws Exception {
        return (Element) xpath.evaluate("//ds:Signature[1]", doc, XPathConstants.NODE);
    }

    // -----------------------------------------------------------------
    // Helpers — XPath
    // -----------------------------------------------------------------

    private XPath newXPath() {
        XPath xpath = XPathFactory.newInstance().newXPath();
        Map<String, String> ns = new HashMap<>();
        ns.put("ds", "http://www.w3.org/2000/09/xmldsig#");
        ns.put("xades132", XAdESConstants.XADES_V132_NS);
        xpath.setNamespaceContext(new DSNamespaceContext(ns));
        return xpath;
    }

    // -----------------------------------------------------------------
    // Helpers — document parsing
    // -----------------------------------------------------------------

    private Document parseDocument(byte[] xml) throws Exception {
        try (InputStream is = new ByteArrayInputStream(xml)) {
            return XMLUtils.read(is, false);
        }
    }

    // -----------------------------------------------------------------
    // Helpers — key & certificate generation
    // -----------------------------------------------------------------

    private KeyPair generateRsaKeyPair() throws Exception {
        return generateKeyPair("RSA", "2048");
    }

    private KeyPair generateKeyPair(String algorithm, String param) throws Exception {
        switch (algorithm) {
            case "RSA": {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(Integer.parseInt(param));
                return kpg.generateKeyPair();
            }
            case "EC": {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
                kpg.initialize(new ECGenParameterSpec(param));
                return kpg.generateKeyPair();
            }
            case "EdDSA": {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance(param);
                return kpg.generateKeyPair();
            }
            default:
                throw new IllegalArgumentException("Unknown key algorithm: " + algorithm);
        }
    }

    private X509Certificate generateSelfSignedCert(KeyPair keyPair,
                                                   String sigAlgorithm,
                                                   String subjectDN) throws Exception {
        return SelfSignedCertGenerator.generate(keyPair, sigAlgorithm, subjectDN, 365);
    }
}
