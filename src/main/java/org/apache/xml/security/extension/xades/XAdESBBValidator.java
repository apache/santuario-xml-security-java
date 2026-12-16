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

import org.apache.xml.security.algorithms.MessageDigestAlgorithm;
import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.signature.Reference;
import org.apache.xml.security.signature.SignedInfo;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.signature.XMLSignatureInput;
import org.apache.xml.security.transforms.Transforms;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.XMLUtils;
import org.w3c.dom.Element;
import org.w3c.dom.ls.LSInput;
import org.w3c.dom.ls.LSResourceResolver;
import org.xml.sax.ErrorHandler;
import org.xml.sax.SAXException;
import org.xml.sax.SAXNotRecognizedException;
import org.xml.sax.SAXNotSupportedException;
import org.xml.sax.SAXParseException;

import javax.xml.XMLConstants;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import javax.xml.validation.SchemaFactoryConfigurationError;
import javax.xml.validation.Validator;
import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Validates XAdES-B-B (Basic Electronic Signature) qualifying properties embedded in an
 * {@link XMLSignature}.
 *
 * <p><b>Validation performed</b></p>
 * <ol>
 *   <li><b>Presence check</b> — XAdES is present if {@code ds:SignedInfo} contains a
 *       {@code ds:Reference} with {@code @Type} {@link XAdESConstants#REFERENCE_TYPE_SIGNEDPROPERTIES}
 *       or if {@code xades132:QualifyingProperties} is a direct child of a {@code ds:Object} that is
 *       itself a direct child of the {@code ds:Signature}.  If neither holds the result is reported
 *       as {@link XAdESValidationResult#isXAdESPresent()} == {@code false}.  A SignedProperties
 *       reference without {@code QualifyingProperties} at that location, or more than one
 *       {@code QualifyingProperties}, is a violation.  {@code QualifyingProperties} in the namespace
 *       of another XAdES version, such as v1.1.1, is not recognised: it is reported as not present,
 *       or as a violation if {@code ds:SignedInfo} contains the {@code ds:Reference} above.
 *       {@code QualifyingPropertiesReference} is always a violation: the baseline does not allow
 *       it.</li>
 *   <li><b>SignedProperties binding</b> — the {@code QualifyingProperties} must have exactly one
 *       direct child {@code xades132:SignedProperties} with an {@code Id}, and {@code ds:SignedInfo}
 *       must contain exactly one {@code ds:Reference} whose {@code @Type} equals
 *       {@link XAdESConstants#REFERENCE_TYPE_SIGNEDPROPERTIES}. That reference's {@code @URI}
 *       must name the {@code Id}, dereference to that very element, use only canonicalization
 *       transforms ({@link XAdESConstants#ALLOWED_SIGNED_PROPERTIES_TRANSFORMS}), and its digest
 *       must verify. If the binding fails, the remaining checks are skipped: properties that
 *       are not covered by the signature are never reported as validated.</li>
 *   <li><b>XSD structural validation</b> — validates the {@code QualifyingProperties} subtree
 *       against the bundled XAdES v1.3.2 schema ({@code XAdES01903v132-201601.xsd}) and, for the
 *       unsigned properties added there, the v1.4.1 schema ({@code XAdES01903v141-202107.xsd}). That
 *       v1.4.1 schema does not define {@code AnyValidationData} and {@code RenewedDigestsV2}:
 *       signatures with these unsigned properties are rejected.</li>
 *   <li><b>Target attribute</b> — {@code QualifyingProperties/@Target} must equal
 *       {@code "#"} + the signature element {@code Id}.</li>
 *   <li><b>Signing certificate digest</b> — the {@code CertDigest} value at
 *       {@code SignedProperties/SignedSignatureProperties/SigningCertificateV2/Cert[1]} must match
 *       the digest of the provided signing certificate. Only the digest is compared:
 *       {@code IssuerSerial} and {@code IssuerSerialV2} are unverified hints (ETSI EN 319 132-1,
 *       clause 5.2.2, note 2), so callers must not rely on them.</li>
 *   <li><b>Baseline properties</b> (ETSI EN 319 132-1 V1.3.1, clause 6.3) — {@code SigningTime} and
 *       {@code SigningCertificateV2} must be present. The properties they or others replace,
 *       {@code SigningCertificate}, {@code SignatureProductionPlace} and {@code SignerRole}, must not
 *       be, unless {@link #withAllowLegacyProperties} is used. Having both versions of the signing
 *       certificate is always a violation.</li>
 *   <li><b>Data objects</b> — {@code ds:SignedInfo} must have a {@code ds:Reference} besides the one to
 *       {@code SignedProperties}. Each {@code ds:Reference}, except to {@code SignedProperties} and to a
 *       countersigned signature, must have a unique {@code Id} and exactly one
 *       {@code DataObjectFormat} with a {@code MimeType}. A {@code DataObjectFormat} for anything else,
 *       such as a {@code ds:Reference} in a {@code ds:Manifest}, is a violation. The
 *       {@code MimeType} is not compared with the data or with {@code ds:Object/@MimeType}.</li>
 *   <li><b>Certificate in KeyInfo</b> — {@code ds:KeyInfo/ds:X509Data} must contain the provided
 *       signing certificate. {@code ds:KeyInfo} is not necessarily signed: this only checks
 *       conformance and says nothing about trust.</li>
 * </ol>
 *
 * <p><b>Id handling</b></p>
 * <p>The {@code SignedProperties} reference can only be resolved if the {@code Id} of that element is
 * registered as an XML ID. {@link XMLSignature} does this when it parses the signature, so callers do not
 * need to, and {@code validate()} and {@link XMLSignature#checkSignatureValue} can be called in any order.
 * The validator does not change Id registrations.
 * <ul>
 *   <li>If the {@code Id} is already registered for another element, that registration is kept and the
 *       result is invalid.</li>
 *   <li>Callers remain responsible for the Ids of <b>their own</b> signed elements. Register these
 *       before creating the {@code XMLSignature}, one specific element at a time; never register every
 *       Id-like attribute of an untrusted document, as that enables signature wrapping.</li>
 * </ul>
 *
 * <p><b>What a valid result does not mean</b></p>
 * <p>The validator checks the XAdES properties and the digest of the {@code SignedProperties}
 * reference. {@link XAdESValidationResult#isValid()} does not cover:
 * <ul>
 *   <li>{@code SignatureValue} and the other references: call {@link XMLSignature#checkSignatureValue}
 *       with the same certificate</li>
 *   <li>whether the signing certificate is trusted, unexpired and not revoked</li>
 *   <li>whether the references cover the content that the application uses (signature wrapping)</li>
 *   <li>{@code UnsignedProperties}, including timestamps, and anything else outside
 *       {@code SignedProperties}: it is not bound to the signature, and only its structure is checked.
 *       Such content must be verified independently</li>
 *   <li>{@code SigningTime}: it is what the signer claims, not proof of time</li>
 * </ul>
 *
 * <p><b>Usage</b></p>
 * <pre>{@code
 * XMLSignature signature = new XMLSignature(signatureElement, "", true);
 * XAdESValidationResult result = new XAdESBBValidator().validate(signature, signingCertificate);
 * // not accepted if XAdES is absent, a XAdES check failed or core verification failed
 * boolean accepted = result.isValid() && signature.checkSignatureValue(signingCertificate);
 * // still to be checked: certificate trust, and what the references cover
 * }</pre>
 *
 * <p>Messages may contain values from the signature. These are shortened and stripped of control
 * characters, and the number of messages per check is limited, so they can be logged.
 *
 * <p>{@link XAdESValidationResult#isXAdESPresent()} is informational. Callers that require XAdES
 * must check {@link XAdESValidationResult#isValid()}.
 *
 * <p>The schema is loaded once at class-load time and reused across instances. If it cannot be
 * loaded, every signature with XAdES properties is reported as invalid.
 *
 * @see <a href="https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf">
 *      ETSI EN 319 132-1 (XAdES)</a>
 */
public final class XAdESBBValidator {

    private static final String SCHEMA_PATH = "/bindings/schemas/";

    /** The v1.3.2 schema, imported by the v1.4.1 root schema. */
    private static final String XADES_V132_SCHEMA = "XAdES01903v132-201601.xsd";

    /** Root schema. */
    static final String XADES_V141_SCHEMA = "XAdES01903v141-202107.xsd";

    /** The only schemas that may be imported by the root schema. */
    private static final Set<String> IMPORTED_SCHEMAS = Set.of("xmldsig-core-schema.xsd", XADES_V132_SCHEMA);

    /**
     * Schema is thread-safe once constructed; load once and share.
     * Null if schema loading failed at class init time.
     */
    private static final Schema XADES_SCHEMA = loadSchema(XADES_V141_SCHEMA);

    /**
     * Loads a bundled schema. Never throws for a missing or broken schema or parser: this runs in the
     * static initializer, where an exception would make the class unusable.
     *
     * @param resource file name of the schema in {@code /bindings/schemas/}
     * @return the schema, or {@code null} if it cannot be loaded
     */
    static Schema loadSchema(String resource) {
        try (InputStream is = openSchema(resource)) {
            SchemaFactory sf = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
            sf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            denyExternalAccess(sf::setProperty);
            sf.setResourceResolver(new SchemaResourceResolver());
            return sf.newSchema(new StreamSource(is, resource));
        } catch (SAXException | IOException | RuntimeException | SchemaFactoryConfigurationError e) {
            // Logged here; validate() reports the violation rather than crashing callers
            System.getLogger(XAdESBBValidator.class.getName())
                    .log(System.Logger.Level.ERROR,
                            "Failed to load XAdES schema - all XAdES signatures will be rejected", e);
            return null;
        }
    }

    /**
     * Opens a bundled schema through this class, not the thread context class loader: that one may be
     * {@code null}, or supply a different file with the same name.
     */
    private static InputStream openSchema(String resource) {
        InputStream is = XAdESBBValidator.class.getResourceAsStream(SCHEMA_PATH + resource);
        if (is == null) {
            throw new IllegalStateException("XAdES schema not found: " + resource);
        }
        return is;
    }

    /** Forbids access to external DTDs and schemas, where the XML parser supports these JAXP properties. */
    private static void denyExternalAccess(PropertySetter setter) throws SAXException {
        for (String property : List.of(XMLConstants.ACCESS_EXTERNAL_DTD, XMLConstants.ACCESS_EXTERNAL_SCHEMA)) {
            try {
                setter.setProperty(property, "");
            } catch (SAXNotRecognizedException | SAXNotSupportedException e) {
                // e.g. Apache Xerces; imports are still limited by SchemaResourceResolver
                System.getLogger(XAdESBBValidator.class.getName())
                        .log(System.Logger.Level.DEBUG, "XML parser does not support {0}", property);
            }
        }
    }

    /** {@code setProperty} of {@link SchemaFactory} or {@link Validator}. */
    @FunctionalInterface
    private interface PropertySetter {
        void setProperty(String name, Object value) throws SAXNotRecognizedException, SAXNotSupportedException;
    }

    /** Maximum length of an attacker-influenced value embedded in a violation message. */
    private static final int MAX_MESSAGE_VALUE_LENGTH = 256;

    /** Maximum number of messages of one kind; unsigned content can cause any number of errors. */
    static final int MAX_MESSAGES = 50;

    private static final String ID_ATTRIBUTE = "Id";

    private final boolean secureValidation;

    private final boolean allowLegacyProperties;

    /** {@code null} if the schema could not be loaded. */
    private final Schema schema;

    public XAdESBBValidator() {
        this(true);
    }

    /**
     * @param secureValidation if {@code true}, the digest algorithms of the SignedProperties
     *                         {@code ds:Reference} and of {@code CertDigest} must be in
     *                         {@link XAdESConstants#APPROVED_CERT_DIGEST_ALGORITHM_URIS}. For untrusted
     *                         input the {@link XMLSignature} must also be created with secure validation on.
     */
    public XAdESBBValidator(boolean secureValidation) {
        this(secureValidation, XADES_SCHEMA);
    }

    /** For tests: uses the given schema, where {@code null} means that it could not be loaded. */
    XAdESBBValidator(boolean secureValidation, Schema schema) {
        this(secureValidation, false, schema);
    }

    private XAdESBBValidator(boolean secureValidation, boolean allowLegacyProperties, Schema schema) {
        this.secureValidation = secureValidation;
        this.allowLegacyProperties = allowLegacyProperties;
        this.schema = schema;
    }

    /**
     * Returns a validator with the same settings that does or does not accept the properties that the
     * baseline has replaced: {@code SigningCertificate} (instead of {@code SigningCertificateV2}),
     * {@code SignatureProductionPlace} and {@code SignerRole}. By default they are not accepted. All
     * other checks stay the same; the digest in {@code SigningCertificate} is verified too.
     *
     * @param allowLegacyProperties {@code true} to accept existing signatures with these properties
     * @return a new validator; this one is not changed
     */
    public XAdESBBValidator withAllowLegacyProperties(boolean allowLegacyProperties) {
        return new XAdESBBValidator(secureValidation, allowLegacyProperties, schema);
    }

    /**
     * Validates XAdES-B-B properties in {@code signature}.
     *
     * @param signature          the {@link XMLSignature} to check. The validator does not verify
     *                           {@code SignatureValue}: {@link XAdESValidationResult#isValid()} never
     *                           implies core validity, callers must call
     *                           {@link XMLSignature#checkSignatureValue} separately
     * @param signingCertificate the certificate used to create the signature;
     *                           used to check the {@code CertDigest} value; must not be
     *                           {@code null}, a {@code null} value makes the result invalid
     * @return validation result; never {@code null}. An unexpected error while processing the
     *         signature is reported as a violation
     */
    public XAdESValidationResult validate(XMLSignature signature,
                                          X509Certificate signingCertificate) {
        Objects.requireNonNull(signature, "signature");
        List<String> violations = new ArrayList<>();
        try {
            return validate(signature, signingCertificate, violations);
        } catch (RuntimeException e) {
            // Malformed input must not crash the caller, as in XMLSignature.checkSignatureValue
            System.getLogger(XAdESBBValidator.class.getName())
                    .log(System.Logger.Level.DEBUG, "Unexpected error during XAdES validation", e);
            violations.add("Unexpected error during XAdES validation: " + sanitize(e.toString()));
            return new XAdESValidationResult(true, violations);
        }
    }

    private XAdESValidationResult validate(XMLSignature signature,
                                           X509Certificate signingCertificate,
                                           List<String> violations) {
        // Presence is decided from SignedInfo too: it is covered by SignatureValue, so an attacker
        // cannot hide XAdES by moving the unsigned ds:Object
        List<Reference> references;
        try {
            references = getReferences(signature.getSignedInfo());
        } catch (XMLSecurityException e) {
            violations.add("Cannot read ds:SignedInfo references: " + sanitize(e.getMessage()));
            return new XAdESValidationResult(true, violations);
        }

        List<Reference> spRefs = findSignedPropertiesReferences(references);

        if (!findInObjects(signature, XAdESConstants.TAG_QUALIFYING_PROPERTIES_REFERENCE).isEmpty()) {
            violations.add("xades132:QualifyingPropertiesReference is not allowed");
            return new XAdESValidationResult(true, violations);
        }

        List<Element> qualifyingPropsList = findInObjects(signature, XAdESConstants.TAG_QUALIFYING_PROPERTIES);
        if (qualifyingPropsList.isEmpty()) {
            if (spRefs.isEmpty()) {
                return XAdESValidationResult.notPresent();
            }
            violations.add("SignedProperties reference present but no xades132:QualifyingProperties "
                    + "found directly under ds:Signature/ds:Object");
            return new XAdESValidationResult(true, violations);
        }
        if (qualifyingPropsList.size() > 1) {
            violations.add("Multiple xades132:QualifyingProperties elements found in ds:Signature ("
                    + qualifyingPropsList.size() + "); exactly one is allowed");
            return new XAdESValidationResult(true, violations);
        }
        Element qualifyingProps = qualifyingPropsList.get(0);

        Element signedProps = findSignedProperties(qualifyingProps, violations);
        if (signedProps == null
                || !validateSignedPropertiesReference(spRefs, signedProps, violations)) {
            return new XAdESValidationResult(true, violations);
        }

        // XMLSignature does not take over an Id that another element owns
        String id = signedProps.getAttributeNS(null, ID_ATTRIBUTE);
        Element idOwner = signedProps.getOwnerDocument().getElementById(id);
        if (idOwner != null && idOwner != signedProps) {
            violations.add("SignedProperties Id '" + sanitize(id) + "' is already registered for another element");
            return new XAdESValidationResult(true, violations);
        }

        List<String> warnings = new ArrayList<>();
        // Unbound properties are attacker-controlled: do not validate their content
        if (validateSignedPropertiesBinding(spRefs.get(0), signedProps, violations)) {
            validateSchema(qualifyingProps, violations, warnings);
            validateTarget(qualifyingProps, signature, violations);
            validateSignatureProperties(signedProps, violations);
            validateDataObjects(references, signedProps, violations);
            if (signingCertificate == null) {
                violations.add("No signing certificate provided — SigningCertificate binding cannot be verified");
            } else {
                validateCertDigest(signedProps, signingCertificate, violations);
                validateKeyInfo(signature, signingCertificate, violations);
            }
        }
        return new XAdESValidationResult(true, violations, warnings);
    }

    /**
     * Returns all XAdES v1.3.2 elements with the given name that are direct children of a
     * {@code ds:Object} that is a direct child of the signature element. Elements nested
     * deeper (e.g. inside a counter-signature or a {@code ds:Manifest}) belong to other
     * structures and are ignored.
     */
    private static List<Element> findInObjects(XMLSignature signature, String localName) {
        List<Element> result = new ArrayList<>();
        for (Element object : XMLUtils.selectDsNodes(signature.getElement().getFirstChild(),
                Constants._TAG_OBJECT)) {
            result.addAll(Arrays.asList(XMLUtils.selectNodes(object.getFirstChild(),
                    XAdESConstants.XADES_V132_NS, localName)));
        }
        return result;
    }

    private static List<Reference> getReferences(SignedInfo signedInfo) throws XMLSecurityException {
        List<Reference> result = new ArrayList<>();
        for (int i = 0; i < signedInfo.getLength(); i++) {
            result.add(signedInfo.item(i));
        }
        return result;
    }

    private static List<Reference> findSignedPropertiesReferences(List<Reference> references) {
        List<Reference> result = new ArrayList<>();
        for (Reference ref : references) {
            if (XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES.equals(ref.getType())) {
                result.add(ref);
            }
        }
        return result;
    }

    private Element findSignedProperties(Element qualifyingProps, List<String> violations) {
        Element[] signedPropsList = XMLUtils.selectNodes(qualifyingProps.getFirstChild(),
                XAdESConstants.XADES_V132_NS, XAdESConstants.TAG_SIGNED_PROPERTIES);
        if (signedPropsList.length == 0) {
            violations.add("No xades132:SignedProperties element found in QualifyingProperties");
            return null;
        }
        if (signedPropsList.length > 1) {
            violations.add("Multiple xades132:SignedProperties elements found in QualifyingProperties");
            return null;
        }
        Element signedProps = signedPropsList[0];
        String id = signedProps.getAttributeNS(null, ID_ATTRIBUTE);
        if (id.isBlank()) {
            violations.add("xades132:SignedProperties has no Id attribute and cannot be referenced");
            return null;
        }
        return signedProps;
    }

    // -------------------------------------------------------------------------
    // XSD validation
    // -------------------------------------------------------------------------

    private void validateSchema(Element qualifyingProps, List<String> violations, List<String> warnings) {
        if (schema == null) {
            violations.add("XAdES schema not available — the structure cannot be validated");
            return;
        }
        SchemaErrorCollector collector = new SchemaErrorCollector(violations, warnings);
        try {
            Validator validator = schema.newValidator();
            validator.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            denyExternalAccess(validator::setProperty);
            // Collects the schema violations rather than stopping at the first error
            validator.setErrorHandler(collector);
            validator.validate(new DOMSource(qualifyingProps));
        } catch (SAXException | IOException e) {
            // A collector that stopped the validation has already reported why
            if (!collector.isStopped()) {
                violations.add("XSD validation error: " + sanitize(e.getMessage()));
            }
        }
    }

    // -------------------------------------------------------------------------
    // Semantic checks
    // -------------------------------------------------------------------------

    private void validateTarget(Element qualifyingProps,
                                XMLSignature signature,
                                List<String> violations) {
        String target = qualifyingProps.getAttribute("Target");
        String signatureId = signature.getId();
        if (signatureId == null || signatureId.isBlank()) {
            violations.add("QualifyingProperties/@Target validation skipped: " +
                    "ds:Signature has no Id attribute");
            return;
        }
        String expected = "#" + signatureId;
        if (!expected.equals(target)) {
            violations.add("QualifyingProperties/@Target '" + sanitize(target) +
                    "' does not match expected '" + sanitize(expected) + "'");
        }
    }

    /**
     * Verifies that exactly one {@code SignedProperties}-typed reference exists and that its URI names
     * the {@code Id} of {@code signedProps}. Nothing is dereferenced.
     *
     * @return {@code true} if it does; otherwise a violation has been added
     */
    private static boolean validateSignedPropertiesReference(List<Reference> spRefs,
                                                             Element signedProps,
                                                             List<String> violations) {
        if (spRefs.size() > 1) {
            violations.add("Multiple ds:Reference elements with @Type='" +
                    XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES + "' found");
            return false;
        }
        if (spRefs.isEmpty()) {
            violations.add("No ds:Reference with @Type='" +
                    XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES +
                    "' found — SignedProperties is not covered by the signature");
            return false;
        }
        String id = signedProps.getAttributeNS(null, ID_ATTRIBUTE);
        String uri = spRefs.get(0).getURI();
        if (!XAdESUtils.isReferenceToId(uri, id)) {
            violations.add("SignedProperties reference URI '" + sanitize(uri) +
                    "' does not point to SignedProperties Id '" + sanitize(id) + "'");
            return false;
        }
        return true;
    }

    /**
     * Verifies that {@code signedProps} is the element covered by the signature: the reference
     * dereferences to this element, only uses canonicalization transforms and its digest verifies.
     *
     * @return {@code true} if the binding holds; otherwise a violation has been added
     */
    private boolean validateSignedPropertiesBinding(Reference spRef,
                                                    Element signedProps,
                                                    List<String> violations) {
        try {
            // The dereferenced node must be exactly the validated element; this also defeats
            // duplicate-Id wrapping when secure validation is disabled in the resolver
            XMLSignatureInput input = spRef.getContentsBeforeTransformation();
            if (input == null || input.getSubNode() != signedProps) {
                violations.add("SignedProperties reference '" + sanitize(spRef.getURI()) +
                        "' does not resolve to the validated xades132:SignedProperties element");
                return false;
            }

            Transforms transforms = spRef.getTransforms();
            if (transforms != null) {
                for (int i = 0; i < transforms.getLength(); i++) {
                    String algorithm = transforms.item(i).getURI();
                    if (!XAdESConstants.ALLOWED_SIGNED_PROPERTIES_TRANSFORMS.contains(algorithm)) {
                        violations.add("Disallowed transform on SignedProperties reference: " + sanitize(algorithm));
                        return false;
                    }
                }
            }

            MessageDigestAlgorithm mda = spRef.getMessageDigestAlgorithm();
            if (mda == null) {
                violations.add("SignedProperties reference has no ds:DigestMethod/@Algorithm");
                return false;
            }
            String digestUri = mda.getAlgorithmURI();
            if (secureValidation && !XAdESConstants.APPROVED_CERT_DIGEST_ALGORITHM_URIS.contains(digestUri)) {
                violations.add("SignedProperties reference uses a weak or disallowed digest algorithm: "
                        + sanitize(digestUri));
                return false;
            }

            if (!spRef.verify()) {
                violations.add("SignedProperties reference digest does not verify — " +
                        "SignedProperties has been modified");
                return false;
            }
            return true;
        } catch (XMLSecurityException e) {
            violations.add("Cannot verify SignedProperties reference: " + sanitize(e.getMessage()));
            return false;
        }
    }

    /** Checks which signature properties are present; their content is checked by the schema. */
    private void validateSignatureProperties(Element signedProps, List<String> violations) {
        Element ssp = firstChildElement(signedProps, XAdESConstants.TAG_SIGNED_SIGNATURE_PROPERTIES);
        if (firstChildElement(ssp, XAdESConstants.TAG_SIGNING_TIME) == null) {
            violations.add("Mandatory property SigningTime is missing");
        }
        boolean legacyCertificate = firstChildElement(ssp, XAdESConstants.TAG_SIGNING_CERTIFICATE) != null;
        if (firstChildElement(ssp, XAdESConstants.TAG_SIGNING_CERTIFICATE_V2) == null
                && !(allowLegacyProperties && legacyCertificate)) {
            violations.add("Mandatory property SigningCertificateV2 is missing");
        }
        if (!allowLegacyProperties) {
            for (String name : List.of(XAdESConstants.TAG_SIGNING_CERTIFICATE,
                    XAdESConstants.TAG_SIGNATURE_PRODUCTION_PLACE, XAdESConstants.TAG_SIGNER_ROLE)) {
                if (firstChildElement(ssp, name) != null) {
                    violations.add("Deprecated property " + name + " is not allowed");
                }
            }
        }
    }

    /**
     * Checks that each signed data object has exactly one {@code DataObjectFormat}. Ids are compared as
     * strings with those in {@code ds:SignedInfo}, not resolved in the document.
     */
    private static void validateDataObjects(List<Reference> references,
                                            Element signedProps,
                                            List<String> violations) {
        if (references.size() < 2) {
            violations.add("The signature covers nothing but its own SignedProperties");
            return;
        }
        CappedMessages messages = new CappedMessages(violations, "Further data object violations omitted");

        Map<String, Integer> referenceIds = new HashMap<>();
        for (Reference ref : references) {
            if (ref.getId() != null && !ref.getId().isBlank()) {
                referenceIds.merge("#" + ref.getId(), 1, Integer::sum);
            }
        }

        Map<String, Integer> formats = new HashMap<>();
        Element sdop = firstChildElement(signedProps, XAdESConstants.TAG_SIGNED_DATA_OBJECT_PROPERTIES);
        if (sdop != null) {
            for (Element format : XMLUtils.selectNodes(sdop.getFirstChild(),
                    XAdESConstants.XADES_V132_NS, XAdESConstants.TAG_DATA_OBJECT_FORMAT)) {
                String target = format.getAttributeNS(null, "ObjectReference");
                formats.merge(target, 1, Integer::sum);
                if (!referenceIds.containsKey(target)) {
                    messages.add("DataObjectFormat/@ObjectReference '" + sanitize(target)
                            + "' does not name a ds:Reference in ds:SignedInfo");
                }
                Element mimeType = firstChildElement(format, XAdESConstants.TAG_MIME_TYPE);
                if (mimeType == null || mimeType.getTextContent().isBlank()) {
                    messages.add("DataObjectFormat for '" + sanitize(target) + "' has no MimeType");
                }
            }
        }

        for (Reference ref : references) {
            if (XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES.equals(ref.getType())
                    || XAdESConstants.REFERENCE_TYPE_COUNTERSIGNED_SIGNATURE.equals(ref.getType())) {
                continue;
            }
            String id = ref.getId();
            if (id == null || id.isBlank()) {
                messages.add("ds:Reference with URI '" + sanitize(ref.getURI())
                        + "' has no Id, so it has no DataObjectFormat");
                continue;
            }
            if (referenceIds.get("#" + id) > 1) {
                messages.add("More than one ds:Reference has the Id '" + sanitize(id) + "'");
            }
            int count = formats.getOrDefault("#" + id, 0);
            if (count != 1) {
                messages.add("ds:Reference with Id '" + sanitize(id) + "' must have exactly one DataObjectFormat, but has "
                        + count);
            }
        }
    }

    private static void validateKeyInfo(XMLSignature signature,
                                        X509Certificate signingCertificate,
                                        List<String> violations) {
        try {
            if (!XAdESUtils.containsCertificate(
                    XAdESUtils.findX509Data(signature.getElement()), signingCertificate.getEncoded())) {
                violations.add("ds:KeyInfo/ds:X509Data does not contain the signing certificate");
            }
        } catch (CertificateEncodingException e) {
            violations.add("Cannot encode signing certificate: " + sanitize(e.getMessage()));
        }
    }

    /**
     * Compares {@code CertDigest} with the digest of the signing certificate. {@code IssuerSerial} and
     * {@code IssuerSerialV2} are not checked; see the class description.
     */
    private void validateCertDigest(Element signedProps,
                                    X509Certificate signingCertificate,
                                    List<String> violations) {
        // SignedProperties/SignedSignatureProperties/SigningCertificate[V2]/Cert[1]/CertDigest
        Element ssp = firstChildElement(signedProps, XAdESConstants.TAG_SIGNED_SIGNATURE_PROPERTIES);
        Element signingCert = firstChildElement(ssp, XAdESConstants.TAG_SIGNING_CERTIFICATE);
        Element signingCertV2 = firstChildElement(ssp, XAdESConstants.TAG_SIGNING_CERTIFICATE_V2);
        if (signingCert != null && signingCertV2 != null) {
            violations.add("Both SigningCertificate and SigningCertificateV2 present; exactly one is allowed");
            return;
        }
        Element certDigest = firstChildElement(signingCertV2 != null ? signingCertV2 : signingCert,
                XAdESConstants.TAG_CERT);
        certDigest = firstChildElement(certDigest, XAdESConstants.TAG_CERT_DIGEST);
        if (certDigest == null) {
            violations.add("No xades132:CertDigest element found in " +
                    "SignedProperties/SignedSignatureProperties/SigningCertificate[V2]/Cert");
            return;
        }

        String algorithmURI = getChildTextContent(certDigest,
                Constants.SignatureSpecNS, "DigestMethod", "Algorithm");
        String digestValueB64 = getChildTextContent(certDigest,
                Constants.SignatureSpecNS, "DigestValue", null);

        if (algorithmURI == null || algorithmURI.isBlank()) {
            violations.add("CertDigest/ds:DigestMethod/@Algorithm is missing or empty");
            return;
        }
        if (digestValueB64 == null || digestValueB64.isBlank()) {
            violations.add("CertDigest/ds:DigestValue is missing or empty");
            return;
        }

        if (secureValidation && !XAdESConstants.APPROVED_CERT_DIGEST_ALGORITHM_URIS.contains(algorithmURI)) {
            violations.add("CertDigest uses a weak or disallowed digest algorithm: " + sanitize(algorithmURI));
            return;
        }

        byte[] reportedDigest;
        try {
            // xs:base64Binary allows XML whitespace; any other non-alphabet character is rejected
            reportedDigest = Base64.getDecoder().decode(digestValueB64.replaceAll("[ \\t\\r\\n]", ""));
        } catch (IllegalArgumentException e) {
            violations.add("CertDigest/ds:DigestValue is not valid Base64: " + sanitize(e.getMessage()));
            return;
        }

        byte[] actualDigest;
        try {
            byte[] certDer = signingCertificate.getEncoded();
            actualDigest = MessageDigestAlgorithm.getDigestInstance(algorithmURI).digest(certDer);
        } catch (CertificateEncodingException | XMLSecurityException e) {
            violations.add("Cannot compute signing certificate digest: " + sanitize(e.getMessage()));
            return;
        }

        if (!Arrays.equals(actualDigest, reportedDigest)) {
            violations.add("CertDigest does not match the digest of the signing certificate " +
                    "(algorithm=" + sanitize(algorithmURI) + ")");
        }
    }

    /**
     * Makes an attacker-influenced value safe to embed in a violation message: control characters
     * (including CR/LF) and the Unicode line separators are replaced with {@code '?'} and the value
     * is truncated.
     */
    private static String sanitize(String value) {
        if (value == null) {
            return "null";
        }
        boolean truncated = value.length() > MAX_MESSAGE_VALUE_LENGTH;
        StringBuilder sb = new StringBuilder(truncated ? value.substring(0, MAX_MESSAGE_VALUE_LENGTH) : value);
        for (int i = 0; i < sb.length(); i++) {
            char c = sb.charAt(i);
            if (Character.isISOControl(c) || c == '\u2028' || c == '\u2029') {
                sb.setCharAt(i, '?');
            }
        }
        return truncated ? sb.append("...").toString() : sb.toString();
    }

    // -------------------------------------------------------------------------
    // DOM helpers
    // -------------------------------------------------------------------------

    /** Returns the first direct XAdES v1.3.2 child element, or {@code null} if absent or parent is {@code null}. */
    private static Element firstChildElement(Element parent, String localName) {
        if (parent == null) {
            return null;
        }
        return XMLUtils.selectNode(parent.getFirstChild(), XAdESConstants.XADES_V132_NS, localName, 0);
    }

    /**
     * Returns the text content of a direct child element, or the value of {@code attributeName}
     * on that child if {@code attributeName} is non-null.
     */
    private String getChildTextContent(Element parent, String ns, String localName,
                                       String attributeName) {
        Element child = XMLUtils.selectNode(parent.getFirstChild(), ns, localName, 0);
        if (child == null) {
            return null;
        }
        if (attributeName != null) {
            return child.getAttribute(attributeName);
        }
        return child.getTextContent();
    }

    /** Adds at most {@link #MAX_MESSAGES} messages to a list, then one that says the rest is omitted. */
    private static final class CappedMessages {

        private final List<String> target;
        private final String omittedMessage;
        private int count;

        CappedMessages(List<String> target, String omittedMessage) {
            this.target = target;
            this.omittedMessage = omittedMessage;
        }

        /** @return {@code false} if the message was omitted */
        boolean add(String message) {
            if (count > MAX_MESSAGES) {
                return false;
            }
            count++;
            boolean accepted = count <= MAX_MESSAGES;
            target.add(accepted ? message : omittedMessage);
            return accepted;
        }
    }

    /**
     * Collects schema errors as violations and schema warnings as warnings. Stops the validation when
     * there are too many errors; warnings never stop it.
     */
    private static final class SchemaErrorCollector implements ErrorHandler {

        private final CappedMessages violations;
        private final CappedMessages warnings;
        private boolean stopped;

        SchemaErrorCollector(List<String> violations, List<String> warnings) {
            this.violations = new CappedMessages(violations, "Further XSD errors omitted");
            this.warnings = new CappedMessages(warnings, "Further XSD warnings omitted");
        }

        boolean isStopped() {
            return stopped;
        }

        @Override
        public void warning(SAXParseException e) {
            warnings.add("XSD warning: " + sanitize(e.getMessage()));
        }

        @Override
        public void error(SAXParseException e) throws SAXException {
            if (!violations.add("XSD error: " + sanitize(e.getMessage()))) {
                stopped = true;
                throw e;
            }
        }

        @Override
        public void fatalError(SAXParseException e) throws SAXException {
            violations.add("XSD fatal error: " + sanitize(e.getMessage()));
            stopped = true;
            throw e;
        }
    }

    /**
     * Resolves the imports of the root schema to the bundled schemas. Any other name is refused with an
     * exception: returning {@code null} would let the parser look it up itself, possibly on the file
     * system or the network.
     */
    static final class SchemaResourceResolver implements LSResourceResolver {

        @Override
        public LSInput resolveResource(
                String type,
                String namespaceURI,
                String publicId,
                String systemId,
                String baseURI) {

            if (systemId == null || !IMPORTED_SCHEMAS.contains(systemId)) {
                throw new IllegalStateException("Unexpected schema import: " + systemId);
            }
            InputStream is = openSchema(systemId);

            return new LSInput() {
                @Override public Reader getCharacterStream() { return null; }
                @Override public void setCharacterStream(Reader characterStream) {}
                @Override public InputStream getByteStream() { return is; }
                @Override public void setByteStream(InputStream byteStream) {}
                @Override public String getStringData() { return null; }
                @Override public void setStringData(String stringData) {}
                @Override public String getSystemId() { return systemId; }
                @Override public void setSystemId(String systemId) {}
                @Override public String getPublicId() { return publicId; }
                @Override public void setPublicId(String publicId) {}
                @Override public String getBaseURI() { return baseURI; }
                @Override public void setBaseURI(String baseURI) {}
                @Override public String getEncoding() { return "UTF-8"; }
                @Override public void setEncoding(String encoding) {}
                @Override public boolean getCertifiedText() { return false; }
                @Override public void setCertifiedText(boolean certifiedText) {}
            };
        }
    }
}
