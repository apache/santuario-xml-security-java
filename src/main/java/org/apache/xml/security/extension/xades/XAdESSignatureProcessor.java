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
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.extension.SignatureExtensionException;
import org.apache.xml.security.extension.SignaturePreProcessor;
import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.keys.content.X509Data;
import org.apache.xml.security.signature.ObjectContainer;
import org.apache.xml.security.signature.Reference;
import org.apache.xml.security.signature.SignedInfo;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.signature.XMLSignatureException;
import org.apache.xml.security.transforms.TransformationException;
import org.apache.xml.security.transforms.Transforms;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.IDGenerator;
import org.apache.xml.security.utils.XMLUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * Pre-processor that adds XAdES-B-B (Basic Electronic Signature) qualifying properties
 * to an XML signature before digests are computed.
 *
 * <p>The processor:
 * <ol>
 *   <li>Assigns an {@code Id} to the {@code ds:Signature}, {@code ds:SignatureValue} (enables XAdES-T
 *       extension) and {@code ds:Reference} elements that do not have one.</li>
 *   <li>Adds the signing certificate to {@code ds:KeyInfo} if that has no {@code ds:X509Data}.</li>
 *   <li>Builds an XAdES {@code QualifyingProperties} structure containing {@code SignedProperties}
 *       using DOM-based {@link XAdESElementProxy} classes — no JAXB dependency.</li>
 *   <li>Wraps it in a {@code ds:Object} and appends it to the signature.</li>
 *   <li>Adds a {@code ds:Reference} with type {@code SignedProperties} so that
 *       {@code SignedProperties} is covered by the signature digest.</li>
 * </ol>
 *
 * <p>Create an instance using the {@link Builder}:
 * <pre>{@code
 * XAdESSignatureProcessor xades = XAdESSignatureProcessor.builder(certificate)
 *         .withMimeType("#invoice", "application/pdf")
 *         .withDefaultMimeType("text/xml")
 *         .withSignatureCity("Brussels")
 *         .build();
 * sig.addPreProcessor(xades);
 * }</pre>
 *
 * <p>Register this processor after all pre-processors that add a {@code ds:Reference}, preferably
 * <b>last</b>: a {@code DataObjectFormat} is written for each {@code ds:Reference} that exists when it
 * runs. If a later pre-processor adds a reference to a data object, signing fails with a
 * {@link SignatureExtensionException} before anything is digested or signed. The qualifying properties
 * are already in the document then, so start again with a new signature.
 *
 * <p>Signing fails with a {@link SignatureExtensionException}, before anything is changed, if:
 * <ul>
 *   <li>the signature has no {@code ds:Reference} to a data object;</li>
 *   <li>the signature already has qualifying properties, for example because it is signed again;</li>
 *   <li>no MIME type is configured for a reference. It is a signed statement, so it is not guessed;</li>
 *   <li>a MIME type is configured for a URI that no reference to a data object has, for example because
 *       of a typing error;</li>
 *   <li>a reference points to a {@code ds:Object} with a different {@code MimeType};</li>
 *   <li>{@code ds:KeyInfo} has {@code ds:X509Data}, but not with the signing certificate;</li>
 *   <li>the signature was parsed from XML without a {@code ds:KeyInfo}, so the certificate cannot be
 *       added;</li>
 *   <li>two references have the same {@code Id}.</li>
 * </ul>
 *
 * @see <a href="https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf">
 *      ETSI EN 319 132-1 (XAdES)</a>
 */
public final class XAdESSignatureProcessor implements SignaturePreProcessor {

    private static final String ID_PREFIX_SIG = "sig-";
    private static final String ID_PREFIX_SIG_VAL = "sig-val-";
    private static final String ID_PREFIX_SIG_PROP = "sig-prop-";
    private static final String ID_PREFIX_REF = "ref-";

    private final X509Certificate certificate;
    private final String certificateDigestAlgorithmURI;
    private final String signedPropertiesDigestAlgorithmURI;
    private final Clock clock;
    private final boolean signaturePolicyImplied;
    private final String signatureCity;
    private final String signatureCountryName;
    private final List<String> referenceTransformAlgorithms;
    private final Map<String, String> mimeTypes;
    private final String defaultMimeType;

    private XAdESSignatureProcessor(Builder builder) {
        this.certificate = builder.certificate;
        this.certificateDigestAlgorithmURI = builder.certificateDigestAlgorithmURI;
        this.signedPropertiesDigestAlgorithmURI = builder.signedPropertiesDigestAlgorithmURI;
        this.clock = builder.clock;
        this.signaturePolicyImplied = builder.signaturePolicyImplied;
        this.signatureCity = builder.signatureCity;
        this.signatureCountryName = builder.signatureCountryName;
        this.referenceTransformAlgorithms = new ArrayList<>(builder.referenceTransformAlgorithms);
        this.mimeTypes = new HashMap<>(builder.mimeTypes);
        this.defaultMimeType = builder.defaultMimeType;
    }

    /**
     * Creates a builder for configuring an {@link XAdESSignatureProcessor}.
     *
     * @param certificate the signing certificate; must not be {@code null}
     */
    public static Builder builder(X509Certificate certificate) {
        return new Builder(certificate);
    }

    @Override
    public void beforeSigning(XMLSignature signature) throws XMLSignatureException {
        Document doc = signature.getElement().getOwnerDocument();

        // First everything that can fail, so that a refused signature is left unchanged
        checkNoQualifyingProperties(signature);
        List<DataObject> dataObjects = findDataObjects(signature);
        byte[] encodedCertificate = encodeCertificate();
        byte[] certificateDigest = digestCertificate(encodedCertificate);
        Transforms transforms = buildReferenceTransforms(doc);
        ensureCertificateInKeyInfo(signature, encodedCertificate);

        ensureSignatureId(signature);
        ensureSignatureValueId(signature);

        String signatureId = signature.getId();
        String signedPropertiesId = IDGenerator.generateID(ID_PREFIX_SIG_PROP);

        SignedProperties sp = new SignedProperties(doc, signedPropertiesId);
        sp.setSignedSignatureProperties(buildSignedSignatureProperties(doc, certificateDigest));
        if (!dataObjects.isEmpty()) {
            sp.setSignedDataObjectProperties(buildSignedDataObjectProperties(doc, dataObjects));
        }

        QualifyingProperties qp = new QualifyingProperties(doc, "#" + signatureId);
        qp.setSignedProperties(sp);

        ObjectContainer objectContainer = new ObjectContainer(doc);
        objectContainer.appendChild(qp.getElement());
        signature.appendObject(objectContainer);

        signature.addDocument(
                "#" + signedPropertiesId,
                transforms,
                signedPropertiesDigestAlgorithmURI,
                null,
                XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES);
    }

    /**
     * Checks that the properties still describe the signature after the later pre-processors have run.
     * This finds processors in the wrong order; it is not a protection against malicious ones.
     */
    @Override
    public void beforeDigest(XMLSignature signature) throws XMLSignatureException {
        // Read from the DOM, which is what gets signed: SignedInfo caches its references. Nothing is kept
        // in this processor, as it may be used for other signatures at the same time.
        List<Element> references = Arrays.asList(XMLUtils.selectDsNodes(
                signature.getSignedInfo().getElement().getFirstChild(), Constants._TAG_REFERENCE));
        Element signedProperties = findSignedProperties(signature);
        checkSignedPropertiesReference(references, signedProperties);

        Map<String, Integer> referenceIds = new HashMap<>();
        for (Element reference : references) {
            referenceIds.merge("#" + reference.getAttributeNS(null, Constants._ATT_ID), 1, Integer::sum);
        }
        Map<String, Integer> formats = countDataObjectFormats(signedProperties);
        for (Element reference : references) {
            String type = reference.getAttributeNS(null, Constants._ATT_TYPE);
            if (XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES.equals(type)
                    || XAdESConstants.REFERENCE_TYPE_COUNTERSIGNED_SIGNATURE.equals(type)) {
                continue;
            }
            String uri = reference.getAttributeNS(null, Constants._ATT_URI);
            String id = reference.getAttributeNS(null, Constants._ATT_ID);
            int count = isBlank(id) ? 0 : formats.getOrDefault("#" + id, 0);
            if (count == 0) {
                throw new SignatureExtensionException("The ds:Reference with URI '" + uri
                        + "' has no DataObjectFormat. It was added or changed after the XAdESSignatureProcessor"
                        + " had run: register that processor last");
            }
            if (count > 1 || referenceIds.get("#" + id) > 1) {
                throw new SignatureExtensionException("The Id '" + id + "' of the ds:Reference with URI '" + uri
                        + "' is not unique, or has more than one DataObjectFormat. The signature was changed after"
                        + " the XAdESSignatureProcessor had run: register that processor last");
            }
        }
    }

    private static Element findSignedProperties(XMLSignature signature) throws XMLSignatureException {
        List<Element> result = new ArrayList<>();
        for (Element qualifyingProperties
                : XAdESUtils.findInObjects(signature, XAdESConstants.TAG_QUALIFYING_PROPERTIES)) {
            result.addAll(Arrays.asList(XMLUtils.selectNodes(qualifyingProperties.getFirstChild(),
                    XAdESConstants.XADES_V132_NS, XAdESConstants.TAG_SIGNED_PROPERTIES)));
        }
        if (result.size() != 1) {
            throw new SignatureExtensionException("The signature must have one SignedProperties, but has "
                    + result.size() + " after all pre-processors have run");
        }
        return result.get(0);
    }

    private static void checkSignedPropertiesReference(List<Element> references, Element signedProperties)
            throws XMLSignatureException {
        int count = 0;
        for (Element reference : references) {
            if (XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES.equals(
                    reference.getAttributeNS(null, Constants._ATT_TYPE))) {
                count++;
                String uri = reference.getAttributeNS(null, Constants._ATT_URI);
                if (!XAdESUtils.isReferenceToId(uri, signedProperties.getAttributeNS(null, Constants._ATT_ID))) {
                    throw new SignatureExtensionException("The SignedProperties reference with URI '" + uri
                            + "' does not point to the SignedProperties of this signature");
                }
            }
        }
        if (count != 1) {
            throw new SignatureExtensionException("The signature must have one SignedProperties reference, but has "
                    + count + " after all pre-processors have run");
        }
    }

    /** Returns the number of {@code DataObjectFormat} elements for each {@code ObjectReference}. */
    private static Map<String, Integer> countDataObjectFormats(Element signedProperties) {
        Map<String, Integer> result = new HashMap<>();
        for (Element properties : XMLUtils.selectNodes(signedProperties.getFirstChild(),
                XAdESConstants.XADES_V132_NS, XAdESConstants.TAG_SIGNED_DATA_OBJECT_PROPERTIES)) {
            for (Element format : XMLUtils.selectNodes(properties.getFirstChild(),
                    XAdESConstants.XADES_V132_NS, XAdESConstants.TAG_DATA_OBJECT_FORMAT)) {
                result.merge(format.getAttributeNS(null, "ObjectReference"), 1, Integer::sum);
            }
        }
        return result;
    }

    private static void checkNoQualifyingProperties(XMLSignature signature) throws XMLSignatureException {
        for (Element object : findObjects(signature)) {
            for (String name : List.of(XAdESConstants.TAG_QUALIFYING_PROPERTIES,
                    XAdESConstants.TAG_QUALIFYING_PROPERTIES_REFERENCE)) {
                if (XMLUtils.selectNode(object.getFirstChild(), XAdESConstants.XADES_V132_NS, name, 0) != null) {
                    throw new SignatureExtensionException("The signature already has XAdES " + name);
                }
            }
        }
    }

    /** A signed data object: its reference and the format to state for it. */
    private static final class DataObject {
        private final Reference reference;
        private final String mimeType;
        private final String encoding;

        DataObject(Reference reference, String mimeType, String encoding) {
            this.reference = reference;
            this.mimeType = mimeType;
            this.encoding = encoding;
        }
    }

    /** Returns the references that need a {@code DataObjectFormat}; nothing is changed. */
    private List<DataObject> findDataObjects(XMLSignature signature) throws XMLSignatureException {
        SignedInfo signedInfo = signature.getSignedInfo();
        if (signedInfo.getLength() == 0) {
            throw new SignatureExtensionException("The signature has no ds:Reference to a data object");
        }
        List<DataObject> result = new ArrayList<>();
        Set<String> referenceIds = new HashSet<>();
        Set<String> unusedUris = new TreeSet<>(mimeTypes.keySet());
        for (int i = 0; i < signedInfo.getLength(); i++) {
            Reference reference = getReference(signedInfo, i);
            String id = reference.getId();
            if (!isBlank(id) && !referenceIds.add(id)) {
                throw new SignatureExtensionException("More than one ds:Reference has the Id '" + id + "'");
            }
            if (XAdESConstants.REFERENCE_TYPE_SIGNEDPROPERTIES.equals(reference.getType())) {
                throw new SignatureExtensionException("The signature already has a SignedProperties reference");
            }
            if (!XAdESConstants.REFERENCE_TYPE_COUNTERSIGNED_SIGNATURE.equals(reference.getType())) {
                result.add(createDataObject(signature, reference));
                if (reference.getURI() != null) {
                    unusedUris.remove(reference.getURI());
                }
            }
        }
        if (!unusedUris.isEmpty()) {
            throw new SignatureExtensionException("withMimeType is used for URIs that no ds:Reference to a data"
                    + " object has: " + unusedUris + ". Correct the URIs, or register this processor after the"
                    + " ones that add the references");
        }
        return result;
    }

    private static Reference getReference(SignedInfo signedInfo, int index) throws XMLSignatureException {
        try {
            return signedInfo.item(index);
        } catch (XMLSignatureException e) {
            throw e;
        } catch (XMLSecurityException e) {
            throw new SignatureExtensionException("Cannot read ds:Reference " + index, e);
        }
    }

    private DataObject createDataObject(XMLSignature signature, Reference reference) throws XMLSignatureException {
        String uri = reference.getURI();
        String mimeType = mimeTypes.getOrDefault(uri, defaultMimeType);
        if (mimeType == null) {
            throw new SignatureExtensionException("No MIME type configured for the reference with URI '" + uri
                    + "': use withMimeType or withDefaultMimeType");
        }
        String encoding = null;
        for (Element object : findObjects(signature)) {
            String id = object.getAttributeNS(null, Constants._ATT_ID);
            if (id.isEmpty() || !XAdESUtils.isReferenceToId(uri, id)) {
                continue;
            }
            // ETSI EN 319 132-1, clause 5.2.4: the values must be those of the ds:Object, if present
            String objectMimeType = object.getAttributeNS(null, Constants._ATT_MIMETYPE);
            if (!objectMimeType.isEmpty() && !objectMimeType.equals(mimeType)) {
                throw new SignatureExtensionException("The MIME type configured for the reference with URI '" + uri
                        + "' is '" + mimeType + "', but the ds:Object has '" + objectMimeType + "'");
            }
            String objectEncoding = object.getAttributeNS(null, Constants._ATT_ENCODING);
            encoding = objectEncoding.isEmpty() ? null : objectEncoding;
        }
        return new DataObject(reference, mimeType, encoding);
    }

    private static List<Element> findObjects(XMLSignature signature) {
        return Arrays.asList(XMLUtils.selectDsNodes(signature.getElement().getFirstChild(), Constants._TAG_OBJECT));
    }

    private byte[] encodeCertificate() throws XMLSignatureException {
        try {
            return certificate.getEncoded();
        } catch (CertificateEncodingException e) {
            throw new SignatureExtensionException("Cannot encode signing certificate", e);
        }
    }

    private byte[] digestCertificate(byte[] encodedCertificate) throws XMLSignatureException {
        try {
            return MessageDigestAlgorithm.getDigestInstance(certificateDigestAlgorithmURI).digest(encodedCertificate);
        } catch (XMLSecurityException e) {
            throw new SignatureExtensionException(
                    "Digest algorithm not available: " + certificateDigestAlgorithmURI, e);
        }
    }

    /** Changes the signature only if it can add the certificate. */
    private void ensureCertificateInKeyInfo(XMLSignature signature, byte[] encodedCertificate)
            throws XMLSignatureException {
        List<Element> x509Data = XAdESUtils.findX509Data(signature.getElement());
        if (!x509Data.isEmpty()) {
            if (!XAdESUtils.containsCertificate(x509Data, encodedCertificate)) {
                throw new SignatureExtensionException(
                        "ds:KeyInfo has ds:X509Data, but it does not contain the signing certificate");
            }
            return;
        }
        // Creates the ds:KeyInfo, except for a signature that was parsed without one
        KeyInfo keyInfo = signature.getKeyInfo();
        if (keyInfo == null) {
            throw new SignatureExtensionException(
                    "Cannot add the signing certificate: the signature was parsed without a ds:KeyInfo");
        }
        X509Data data = new X509Data(signature.getElement().getOwnerDocument());
        data.addCertificate(encodedCertificate);
        keyInfo.add(data);
    }

    private SignedSignatureProperties buildSignedSignatureProperties(Document doc, byte[] certificateDigest) {
        Cert cert = new Cert(doc);
        cert.setCertDigest(certificateDigestAlgorithmURI, certificateDigest);
        SigningCertificateV2 signingCertificate = new SigningCertificateV2(doc);
        signingCertificate.addCert(cert);

        SignedSignatureProperties ssp = new SignedSignatureProperties(doc);
        ssp.setSigningTime(OffsetDateTime.now(clock));
        ssp.setSigningCertificate(signingCertificate);
        if (signaturePolicyImplied) {
            ssp.setSignaturePolicyImplied();
        }
        if (signatureCity != null || signatureCountryName != null) {
            ssp.setSignatureProductionPlace(signatureCity, signatureCountryName);
        }
        return ssp;
    }

    private static SignedDataObjectProperties buildSignedDataObjectProperties(Document doc,
                                                                              List<DataObject> dataObjects) {
        SignedDataObjectProperties sdop = new SignedDataObjectProperties(doc);
        for (DataObject dataObject : dataObjects) {
            if (isBlank(dataObject.reference.getId())) {
                dataObject.reference.setId(IDGenerator.generateID(ID_PREFIX_REF));
            }
            sdop.addDataObjectFormat(new DataObjectFormat(
                    doc, dataObject.reference.getId(), dataObject.mimeType, dataObject.encoding));
        }
        return sdop;
    }

    private void ensureSignatureId(XMLSignature signature) {
        if (isBlank(signature.getId())) {
            signature.setId(IDGenerator.generateID(ID_PREFIX_SIG));
        }
    }

    private void ensureSignatureValueId(XMLSignature signature){
        if (isBlank(signature.getSignatureValueId())) {
            signature.setSignatureValueId(IDGenerator.generateID(ID_PREFIX_SIG_VAL));
        }
    }

    private Transforms buildReferenceTransforms(Document doc) throws XMLSignatureException {
        if (referenceTransformAlgorithms.isEmpty()) {
            return null;
        }
        Transforms transforms = new Transforms(doc);
        try {
            for (String algorithm : referenceTransformAlgorithms) {
                transforms.addTransform(algorithm);
            }
        } catch (TransformationException e) {
            throw new XMLSignatureException(e);
        }
        return transforms;
    }

    /** Returns an unmodifiable view of the currently configured reference transform algorithms. */
    public List<String> getReferenceTransformAlgorithms() {
        return Collections.unmodifiableList(referenceTransformAlgorithms);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    // -------------------------------------------------------------------------
    // Builder
    // -------------------------------------------------------------------------

    /**
     * Fluent builder for {@link XAdESSignatureProcessor}.
     */
    public static final class Builder {

        /** {@code type/subtype}, both a token as defined in RFC 2045. */
        private static final Pattern MIME_TYPE =
                Pattern.compile("[A-Za-z0-9!#$%&'*+.^_`{|}~-]+/[A-Za-z0-9!#$%&'*+.^_`{|}~-]+");

        private boolean allowWeakAlgorithms = false;
        private final X509Certificate certificate;
        private String certificateDigestAlgorithmURI = XMLCipher.SHA256;
        private String signedPropertiesDigestAlgorithmURI = XMLCipher.SHA256;
        private Clock clock = Clock.systemUTC();
        private boolean signaturePolicyImplied = false;
        private String signatureCity;
        private String signatureCountryName;
        private final List<String> referenceTransformAlgorithms = new ArrayList<>();
        private final Map<String, String> mimeTypes = new HashMap<>();
        private String defaultMimeType;

        private Builder(X509Certificate certificate) {
            this.certificate = Objects.requireNonNull(certificate, "certificate");
        }

        /**
         * Digest algorithm URI used to hash the signing certificate.
         * Defaults to {@code XMLCipher.SHA256} if not set.
         */
        public Builder withCertificateDigestAlgorithmURI(String uri) {
            this.certificateDigestAlgorithmURI = Objects.requireNonNull(uri, "uri");
            return this;
        }

        /**
         * Digest algorithm URI of the {@code ds:Reference} that covers {@code SignedProperties}.
         * Defaults to {@code XMLCipher.SHA256} if not set. It must be in
         * {@link XAdESConstants#APPROVED_CERT_DIGEST_ALGORITHM_URIS}, also if weak algorithms are
         * allowed: this digest binds the properties to the signature.
         */
        public Builder withSignedPropertiesDigestAlgorithmURI(String uri) {
            this.signedPropertiesDigestAlgorithmURI = Objects.requireNonNull(uri, "uri");
            return this;
        }

        /**
         * Clock that provides {@code SigningTime}. Defaults to {@link Clock#systemUTC()}.
         * {@code SigningTime} is always written in UTC, whatever the time zone of the clock.
         */
        public Builder withClock(Clock clock) {
            this.clock = Objects.requireNonNull(clock, "clock");
            return this;
        }

        /**
         * When {@code true}, includes an empty {@code <SignaturePolicyImplied/>} element
         * indicating the policy is implied by the signing context.
         */
        public Builder withSignaturePolicyImplied(boolean signaturePolicyImplied) {
            this.signaturePolicyImplied = signaturePolicyImplied;
            return this;
        }

        /**
         * MIME type of the data object signed by the {@code ds:Reference} with the given URI. It is
         * written to the {@code DataObjectFormat} of that reference.
         *
         * <p>Signing fails if no reference to a data object has exactly this URI. This includes a URI that
         * only a reference to a countersigned signature has, as no {@code DataObjectFormat} is written for
         * that. So use a processor only for signatures that have all the configured URIs.
         *
         * @param referenceUri value of {@code ds:Reference/@URI}, such as {@code "#invoice"}, or
         *                     {@code ""} for the whole document
         * @param mimeType     MIME type in the form {@code type/subtype}, without parameters
         * @throws IllegalArgumentException if {@code mimeType} does not have that form
         */
        public Builder withMimeType(String referenceUri, String mimeType) {
            this.mimeTypes.put(Objects.requireNonNull(referenceUri, "referenceUri"), checkMimeType(mimeType));
            return this;
        }

        /**
         * MIME type of the data objects for which {@link #withMimeType} is not used. There is no
         * default: signing fails if the MIME type of a data object is not configured.
         *
         * @param mimeType MIME type in the form {@code type/subtype}, without parameters
         * @throws IllegalArgumentException if {@code mimeType} does not have that form
         */
        public Builder withDefaultMimeType(String mimeType) {
            this.defaultMimeType = checkMimeType(mimeType);
            return this;
        }

        private static String checkMimeType(String mimeType) {
            Objects.requireNonNull(mimeType, "mimeType");
            if (!MIME_TYPE.matcher(mimeType).matches()) {
                throw new IllegalArgumentException("Not a MIME type in the form type/subtype: " + mimeType);
            }
            return mimeType;
        }

        /** Optional city to include in {@code SignatureProductionPlaceV2}. */
        public Builder withSignatureCity(String city) {
            this.signatureCity = city;
            return this;
        }

        /** Optional country name to include in {@code SignatureProductionPlaceV2}. */
        public Builder withSignatureCountryName(String countryName) {
            this.signatureCountryName = countryName;
            return this;
        }

        /**
         * When {@code true}, allows weak digest algorithms (e.g. SHA-1) to be used for the certificate
         * digest. {@link XAdESBBValidator} rejects such signatures by default. This does not apply to
         * {@link #withSignedPropertiesDigestAlgorithmURI}.
         */
        public Builder withAllowWeakAlgorithms(boolean allowWeakAlgorithms) {
            this.allowWeakAlgorithms = allowWeakAlgorithms;
            return this;
        }

        /**
         * Adds a canonicalization algorithm URI to apply to the {@code SignedProperties} reference
         * before digesting. Algorithms are applied in the order they are added.
         *
         * <p>{@link #build()} accepts only {@link XAdESConstants#ALLOWED_SIGNED_PROPERTIES_TRANSFORMS},
         * as {@link XAdESBBValidator} does, and at most {@link Reference#MAXIMUM_TRANSFORM_COUNT} of
         * them. The "with comments" variants are accepted, but should not be used for new signatures.
         */
        public Builder addReferenceTransformAlgorithm(String algorithm) {
            this.referenceTransformAlgorithms.add(Objects.requireNonNull(algorithm, "algorithm"));
            return this;
        }

        /**
         * @throws IllegalArgumentException if a digest algorithm or transform is not allowed, or if there
         *                                  are too many transforms
         */
        public XAdESSignatureProcessor build() {
            Objects.requireNonNull(certificateDigestAlgorithmURI, "certificateDigestAlgorithmURI");
            if (!this.allowWeakAlgorithms && !XAdESConstants.APPROVED_CERT_DIGEST_ALGORITHM_URIS.contains(certificateDigestAlgorithmURI)) {
                throw new IllegalArgumentException(
                        "certificateDigestAlgorithmURI uses a weak or disallowed digest algorithm: "
                                + certificateDigestAlgorithmURI);
            }
            if (!XAdESConstants.APPROVED_CERT_DIGEST_ALGORITHM_URIS.contains(signedPropertiesDigestAlgorithmURI)) {
                throw new IllegalArgumentException(
                        "signedPropertiesDigestAlgorithmURI uses a weak or disallowed digest algorithm: "
                                + signedPropertiesDigestAlgorithmURI);
            }
            for (String algorithm : referenceTransformAlgorithms) {
                if (!XAdESConstants.ALLOWED_SIGNED_PROPERTIES_TRANSFORMS.contains(algorithm)) {
                    throw new IllegalArgumentException(
                            "Transform not allowed on the SignedProperties reference: " + algorithm);
                }
            }
            if (referenceTransformAlgorithms.size() > Reference.MAXIMUM_TRANSFORM_COUNT) {
                throw new IllegalArgumentException("Too many transforms on the SignedProperties reference: "
                        + referenceTransformAlgorithms.size() + ", maximum " + Reference.MAXIMUM_TRANSFORM_COUNT);
            }
            return new XAdESSignatureProcessor(this);
        }
    }
}
