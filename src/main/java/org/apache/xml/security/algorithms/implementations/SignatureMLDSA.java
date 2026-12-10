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
package org.apache.xml.security.algorithms.implementations;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.security.InvalidAlgorithmParameterException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Set;

import org.apache.xml.security.algorithms.JCEMapper;
import org.apache.xml.security.algorithms.SignatureAlgorithmSpi;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.signature.XMLSignatureException;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.XMLUtils;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * ML-DSA (FIPS 204) signature algorithm implementation for XML-Dsig.
 * Supports ML-DSA-44 (NIST security level 2), ML-DSA-65 (level 3),
 * and ML-DSA-87 (level 5).
 */
public abstract class SignatureMLDSA extends SignatureAlgorithmSpi {

    private static final Logger LOG = System.getLogger(SignatureMLDSA.class.getName());

    // The ML-DSA URIs, the only signature algorithms for which a SignatureContext element is defined
    private static final Set<String> ML_DSA_URIS = Set.of(
        XMLSignature.ALGO_ID_SIGNATURE_MLDSA_44,
        XMLSignature.ALGO_ID_SIGNATURE_MLDSA_65,
        XMLSignature.ALGO_ID_SIGNATURE_MLDSA_87);

    /**
     * Returns whether the given signature algorithm URI is an ML-DSA one.
     */
    public static boolean isMLDSA(String signatureMethodURI) {
        return signatureMethodURI != null && ML_DSA_URIS.contains(signatureMethodURI);
    }

    /**
     * Returns whether the given element name is that of the ML-DSA {@code SignatureContext}
     * element (draft-eastlake-rfc9231bis-xmlsec-uris-09, section 3.3.15).
     */
    public static boolean isSignatureContext(String namespaceURI, String localName) {
        return Constants.XML_DSIG_NS_MORE_26_08.equals(namespaceURI)
            && Constants._TAG_SIGNATURECONTEXT.equals(localName);
    }

    /**
     * Returns the {@code SignatureContext} element of a ds:Signature element, or null if it has none.
     * The draft carries it as the content of a ds:Object child of the signature, so only those
     * are searched, and not for example a signature nested inside a ds:Object.
     *
     * The {@code java.security.Signature} API offers no way to pass a signature context to ML-DSA
     * (see the Non-Goals of JEP 497), so a signature with a SignatureContext can be neither created
     * nor verified correctly here, and callers reject it rather than silently ignore the context.
     */
    public static Element getSignatureContext(Element signatureElement) {
        for (Node object = signatureElement.getFirstChild(); object != null; object = object.getNextSibling()) {
            if (object.getNodeType() != Node.ELEMENT_NODE
                || !Constants.SignatureSpecNS.equals(object.getNamespaceURI())
                || !Constants._TAG_OBJECT.equals(object.getLocalName())) {
                continue;
            }
            for (Node child = object.getFirstChild(); child != null; child = child.getNextSibling()) {
                if (child.getNodeType() == Node.ELEMENT_NODE
                    && isSignatureContext(child.getNamespaceURI(), child.getLocalName())) {
                    return (Element) child;
                }
            }
        }
        return null;
    }

    private final Signature signatureAlgorithm;

    public SignatureMLDSA() throws XMLSignatureException {
        this(null);
    }

    public SignatureMLDSA(Provider provider) throws XMLSignatureException {
        String algorithmID = JCEMapper.translateURItoJCEID(this.engineGetURI());
        LOG.log(Level.DEBUG, "Created SignatureMLDSA using {0}", algorithmID);

        try {
            if (provider == null) {
                String providerId = JCEMapper.getProviderId();
                if (providerId == null) {
                    this.signatureAlgorithm = Signature.getInstance(algorithmID);
                } else {
                    this.signatureAlgorithm = Signature.getInstance(algorithmID, providerId);
                }
            } else {
                this.signatureAlgorithm = Signature.getInstance(algorithmID, provider);
            }
        } catch (NoSuchAlgorithmException | NoSuchProviderException ex) {
            Object[] exArgs = { algorithmID, ex.getLocalizedMessage() };
            throw new XMLSignatureException("algorithms.NoSuchAlgorithm", exArgs);
        }
    }

    @Override
    protected void engineSetParameter(AlgorithmParameterSpec params) throws XMLSignatureException {
        try {
            this.signatureAlgorithm.setParameter(params);
        } catch (InvalidAlgorithmParameterException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected boolean engineVerify(byte[] signature) throws XMLSignatureException {
        try {
            LOG.log(Level.DEBUG, () -> "Called SignatureMLDSA.verify() on " + XMLUtils.encodeToString(signature));
            return this.signatureAlgorithm.verify(signature);
        } catch (SignatureException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected void engineInitVerify(Key publicKey) throws XMLSignatureException {
        engineInitVerify(publicKey, signatureAlgorithm);
    }

    @Override
    protected byte[] engineSign() throws XMLSignatureException {
        try {
            return this.signatureAlgorithm.sign();
        } catch (SignatureException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected void engineInitSign(Key privateKey, SecureRandom secureRandom)
            throws XMLSignatureException {
        engineInitSign(privateKey, secureRandom, this.signatureAlgorithm);
    }

    @Override
    protected void engineInitSign(Key privateKey) throws XMLSignatureException {
        engineInitSign(privateKey, (SecureRandom) null);
    }

    @Override
    protected void engineUpdate(byte[] input) throws XMLSignatureException {
        try {
            this.signatureAlgorithm.update(input);
        } catch (SignatureException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected void engineUpdate(byte input) throws XMLSignatureException {
        try {
            this.signatureAlgorithm.update(input);
        } catch (SignatureException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected void engineUpdate(byte[] buf, int offset, int len) throws XMLSignatureException {
        try {
            this.signatureAlgorithm.update(buf, offset, len);
        } catch (SignatureException ex) {
            throw new XMLSignatureException(ex);
        }
    }

    @Override
    protected String engineGetJCEAlgorithmString() {
        return this.signatureAlgorithm.getAlgorithm();
    }

    @Override
    protected String engineGetJCEProviderName() {
        return this.signatureAlgorithm.getProvider().getName();
    }

    @Override
    protected void engineSetHMACOutputLength(int HMACOutputLength) throws XMLSignatureException {
        throw new XMLSignatureException("algorithms.HMACOutputLengthOnlyForHMAC");
    }

    @Override
    protected void engineInitSign(Key signingKey, AlgorithmParameterSpec algorithmParameterSpec)
            throws XMLSignatureException {
        // As engineSetParameter: the parameters are the provider's to accept or reject
        engineSetParameter(algorithmParameterSpec);
        engineInitSign(signingKey);
    }

    /** ML-DSA-44 — NIST security level 2. */
    public static class SignatureMLDSA44 extends SignatureMLDSA {
        public SignatureMLDSA44() throws XMLSignatureException {
            super();
        }
        public SignatureMLDSA44(Provider provider) throws XMLSignatureException {
            super(provider);
        }
        @Override
        public String engineGetURI() {
            return XMLSignature.ALGO_ID_SIGNATURE_MLDSA_44;
        }
    }

    /** ML-DSA-65 — NIST security level 3. */
    public static class SignatureMLDSA65 extends SignatureMLDSA {
        public SignatureMLDSA65() throws XMLSignatureException {
            super();
        }
        public SignatureMLDSA65(Provider provider) throws XMLSignatureException {
            super(provider);
        }
        @Override
        public String engineGetURI() {
            return XMLSignature.ALGO_ID_SIGNATURE_MLDSA_65;
        }
    }

    /** ML-DSA-87 — NIST security level 5. */
    public static class SignatureMLDSA87 extends SignatureMLDSA {
        public SignatureMLDSA87() throws XMLSignatureException {
            super();
        }
        public SignatureMLDSA87(Provider provider) throws XMLSignatureException {
            super(provider);
        }
        @Override
        public String engineGetURI() {
            return XMLSignature.ALGO_ID_SIGNATURE_MLDSA_87;
        }
    }
}
