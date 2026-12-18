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
import org.apache.xml.security.c14n.Canonicalizer;

import java.util.Set;

/**
 * Namespace URIs, prefixes, element tag constants, and approved algorithm sets for XAdES v1.3.2 and v1.4.1.
 *
 * @see <a href="https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf">
 *      ETSI EN 319 132-1 (XAdES)</a>
 */
public final class XAdESConstants {

    private XAdESConstants() {
    }

    /**
     * Algorithm URIs accepted for the certificate digest in XAdES {@code CertDigest} and for the
     * digest of the SignedProperties {@code ds:Reference}.
     * Only SHA-2 and SHA-3 variants with at least 256-bit output are permitted;
     * MD5, SHA-1, SHA-224, and other weak/deprecated algorithms are rejected.
     * Used by both {@link XAdESSignatureProcessor} (signing) and {@link XAdESBBValidator} (validation)
     */
    public static final Set<String> APPROVED_CERT_DIGEST_ALGORITHM_URIS = Set.of(
            MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA256,
            MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA384,
            MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA512,
            MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA3_256,
            MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA3_384,
            MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA3_512);

    /**
     * Transform algorithm URIs permitted on the {@code ds:Reference} covering
     * {@code xades132:SignedProperties}. Only canonicalization transforms are allowed
     * (see ETSI EN 319 132-1 V1.3.1).
     */
    public static final Set<String> ALLOWED_SIGNED_PROPERTIES_TRANSFORMS = Set.of(
            Canonicalizer.ALGO_ID_C14N_OMIT_COMMENTS,
            Canonicalizer.ALGO_ID_C14N_WITH_COMMENTS,
            Canonicalizer.ALGO_ID_C14N11_OMIT_COMMENTS,
            Canonicalizer.ALGO_ID_C14N11_WITH_COMMENTS,
            Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS,
            Canonicalizer.ALGO_ID_C14N_EXCL_WITH_COMMENTS);

    public static final String XADES_V132_NS = "http://uri.etsi.org/01903/v1.3.2#";
    public static final String XADES_V141_NS = "http://uri.etsi.org/01903/v1.4.1#";

    public static final String XADES_V132_PREFIX = "xades132";
    public static final String XADES_V141_PREFIX = "xades141";

    /** Reference type URI identifying a reference that covers {@code xades132:SignedProperties}. */
    public static final String REFERENCE_TYPE_SIGNEDPROPERTIES = "http://uri.etsi.org/01903#SignedProperties";

    /** Reference type URI identifying a reference to the signature value that is countersigned. */
    public static final String REFERENCE_TYPE_COUNTERSIGNED_SIGNATURE =
            "http://uri.etsi.org/01903#CountersignedSignature";

    public static final String TAG_QUALIFYING_PROPERTIES = "QualifyingProperties";
    public static final String TAG_QUALIFYING_PROPERTIES_REFERENCE = "QualifyingPropertiesReference";
    public static final String TAG_SIGNED_PROPERTIES = "SignedProperties";
    public static final String TAG_SIGNED_SIGNATURE_PROPERTIES = "SignedSignatureProperties";
    public static final String TAG_SIGNED_DATA_OBJECT_PROPERTIES = "SignedDataObjectProperties";
    public static final String TAG_DATA_OBJECT_FORMAT = "DataObjectFormat";
    public static final String TAG_MIME_TYPE = "MimeType";
    public static final String TAG_SIGNING_CERTIFICATE = "SigningCertificate";
    public static final String TAG_SIGNING_CERTIFICATE_V2 = "SigningCertificateV2";
    public static final String TAG_CERT = "Cert";
    public static final String TAG_CERT_DIGEST = "CertDigest";
    public static final String TAG_SIGNING_TIME = "SigningTime";
    public static final String TAG_SIGNATURE_PRODUCTION_PLACE = "SignatureProductionPlace";
    public static final String TAG_SIGNER_ROLE = "SignerRole";
    public static final String TAG_SIGNATURE_POLICY_IMPLIED = "SignaturePolicyImplied";
}
