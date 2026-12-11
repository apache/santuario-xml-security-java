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
package org.apache.xml.security.stax.impl.securityToken;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.DSAKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.security.spec.NamedParameterSpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.crypto.SecretKey;
import javax.xml.namespace.QName;

import org.apache.xml.security.exceptions.DERDecodingException;
import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.ext.InboundSecurityContext;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.stax.XMLSecEvent;
import org.apache.xml.security.stax.securityEvent.AlgorithmSuiteSecurityEvent;
import org.apache.xml.security.stax.securityToken.InboundSecurityToken;
import org.apache.xml.security.stax.securityToken.SecurityTokenConstants;
import org.apache.xml.security.utils.DERDecoderUtils;

/**
 */
public abstract class AbstractInboundSecurityToken extends AbstractSecurityToken implements InboundSecurityToken {

    //prevent recursive key references
    private boolean invoked = false;

    private InboundSecurityContext inboundSecurityContext;
    private List<QName> elementPath;
    private XMLSecEvent xmlSecEvent;
    private SecurityTokenConstants.KeyIdentifier keyIdentifier;
    private final List<InboundSecurityToken> wrappedTokens = new ArrayList<>();
    private InboundSecurityToken keyWrappingToken;
    private boolean includedInMessage = false;

    public AbstractInboundSecurityToken(
            InboundSecurityContext inboundSecurityContext, String id,
            SecurityTokenConstants.KeyIdentifier keyIdentifier, boolean includedInMessage) {
        super(id);

        if (keyIdentifier == null) {
            throw new IllegalArgumentException("No keyIdentifier specified");
        }

        this.inboundSecurityContext = inboundSecurityContext;
        this.keyIdentifier = keyIdentifier;
        this.includedInMessage = includedInMessage;
    }

    private void testAndSetInvocation() throws XMLSecurityException {
        if (invoked) {
            throw new XMLSecurityException("stax.recursiveKeyReference");
        }
        invoked = true;
    }

    private void unsetInvocation() {
        invoked = false;
    }

    @Override
    public SecurityTokenConstants.KeyIdentifier getKeyIdentifier() {
        return keyIdentifier;
    }

    @Override
    public List<QName> getElementPath() {
        return elementPath;
    }

    public void setElementPath(List<QName> elementPath) {
        this.elementPath = Collections.unmodifiableList(elementPath);
    }

    @Override
    public XMLSecEvent getXMLSecEvent() {
        return xmlSecEvent;
    }

    public void setXMLSecEvent(XMLSecEvent xmlSecEvent) {
        this.xmlSecEvent = xmlSecEvent;
    }

    protected Key getKey(String algorithmURI, XMLSecurityConstants.AlgorithmUsage algorithmUsage,
                         String correlationID) throws XMLSecurityException {
        if (algorithmURI == null) {
            return null;
        }
        Key key = keyTable.get(algorithmURI);
        //workaround for user set keys which aren't declared in the xml
        if (key == null) {
            key = keyTable.get("");
        }
        return key;
    }

    @Override
    public final Key getSecretKey(String algorithmURI, XMLSecurityConstants.AlgorithmUsage algorithmUsage,
                                  String correlationID) throws XMLSecurityException {
        if (correlationID == null) {
            throw new IllegalArgumentException("correlationID must not be null");
        }
        testAndSetInvocation();
        try {
            Key key = getKey(algorithmURI, algorithmUsage, correlationID);
            registerKeyAlgorithmSuiteSecurityEvent(key, algorithmURI, algorithmUsage, correlationID);
            return key;
        } finally {
            unsetInvocation();
        }
    }

    /**
     * The parameter set names of the algorithm OIDs of the keys that the AlgorithmSuiteSecurityEvent
     * reports by parameter set, for keys whose algorithm name is just the family.
     */
    private static final Map<String, String> PARAMETER_SETS_BY_OID = Map.of(
            "2.16.840.1.101.3.4.4.1", "ML-KEM-512",
            "2.16.840.1.101.3.4.4.2", "ML-KEM-768",
            "2.16.840.1.101.3.4.4.3", "ML-KEM-1024",
            "2.16.840.1.101.3.4.3.17", "ML-DSA-44",
            "2.16.840.1.101.3.4.3.18", "ML-DSA-65",
            "2.16.840.1.101.3.4.3.19", "ML-DSA-87",
            "1.3.101.112", "Ed25519",
            "1.3.101.113", "Ed448");

    /**
     * The key length of an ML-KEM (FIPS 203) key, as the number of its parameter set: 512, 768 or 1024
     * for ML-KEM-512, ML-KEM-768 and ML-KEM-1024. The parameter set is the key's algorithm name
     * (e.g. BouncyCastle) or, when the algorithm is just "ML-KEM" (the JDK), its NamedParameterSpec.
     *
     * @return the parameter set number, or -1 if the key is not an ML-KEM key
     */
    private static int mlKemKeyLength(Key key) {
        // AsymmetricKey#getParams(), Java 22+
        String name = parameterSetName(key, "ML-KEM", "java.security.AsymmetricKey");
        if (name == null) {
            return -1;
        }
        switch (name) {
            case "ML-KEM-512":
                return 512;
            case "ML-KEM-768":
                return 768;
            case "ML-KEM-1024":
                return 1024;
            default:
                return -1;
        }
    }

    /**
     * The key length of an ML-DSA (FIPS 204) key, as the number of its parameter set: 44, 65 or 87
     * for ML-DSA-44, ML-DSA-65 and ML-DSA-87, as for ML-KEM keys.
     *
     * @return the parameter set number, or -1 if the key is not an ML-DSA key
     */
    private static int mlDsaKeyLength(Key key) {
        // AsymmetricKey#getParams(), Java 22+
        String name = parameterSetName(key, "ML-DSA", "java.security.AsymmetricKey");
        if (name == null) {
            return -1;
        }
        switch (name) {
            case "ML-DSA-44":
                return 44;
            case "ML-DSA-65":
                return 65;
            case "ML-DSA-87":
                return 87;
            default:
                return -1;
        }
    }

    /**
     * The key length of an EdDSA key, as the JDK reports it: 255 for Ed25519 and 448 for Ed448.
     *
     * @return the key length, or -1 if the key is not an EdDSA key
     */
    private static int edDsaKeyLength(Key key) {
        // EdECKey#getParams(), Java 15+
        String name = parameterSetName(key, "EdDSA", "java.security.interfaces.EdECKey");
        if (name == null) {
            return -1;
        }
        switch (name) {
            case "ED25519":
                return 255;
            case "ED448":
                return 448;
            default:
                return -1;
        }
    }

    /**
     * The upper-case parameter set name of a key: its algorithm name (e.g. BouncyCastle's "ML-KEM-768"),
     * or, when the algorithm is just the family (e.g. the JDK's "ML-KEM"), the name of the
     * NamedParameterSpec that the getParams() method of the given key interface returns. Where that
     * method does not exist, e.g. an ML-DSA provider backported to a JDK before 22, the name is taken
     * from the algorithm OID in the key's encoding.
     *
     * @return the parameter set name, or null if it cannot be determined
     */
    private static String parameterSetName(Key key, String family, String keyInterface) {
        String name = key.getAlgorithm();
        if (family.equalsIgnoreCase(name)) {
            name = null;
            try {
                Class<?> keyClass = Class.forName(keyInterface);
                Object params = keyClass.isInstance(key) ? keyClass.getMethod("getParams").invoke(key) : null;
                if (params instanceof NamedParameterSpec) {
                    name = ((NamedParameterSpec) params).getName();
                }
            } catch (ReflectiveOperationException | RuntimeException e) { //NOPMD
                // No getParams(): use the encoding below
            }
            if (name == null) {
                name = PARAMETER_SETS_BY_OID.get(algorithmOID(key));
            }
        }
        return name == null ? null : name.toUpperCase(Locale.ROOT);
    }

    /**
     * The algorithm OID of an X.509 (SubjectPublicKeyInfo) or PKCS#8 (PrivateKeyInfo) encoded key.
     *
     * @return the OID, or null if the key has no such encoding
     */
    private static String algorithmOID(Key key) {
        String format = key.getFormat();
        boolean pkcs8 = "PKCS#8".equalsIgnoreCase(format);
        if (!pkcs8 && !"X.509".equalsIgnoreCase(format)) {
            return null;
        }
        byte[] encoded = key.getEncoded();
        if (encoded == null) {
            return null;
        }
        try (InputStream inputStream = new ByteArrayInputStream(encoded)) {
            if (inputStream.read() != DERDecoderUtils.TYPE_SEQUENCE) {
                return null;
            }
            DERDecoderUtils.readLength(inputStream);
            if (pkcs8) {
                // skip the version INTEGER
                if (inputStream.read() != 0x02) {
                    return null;
                }
                inputStream.readNBytes(DERDecoderUtils.readLength(inputStream));
            }
            if (inputStream.read() != DERDecoderUtils.TYPE_SEQUENCE) {
                return null;
            }
            DERDecoderUtils.readLength(inputStream);
            return DERDecoderUtils.decodeOID(DERDecoderUtils.readObjectIdentifier(inputStream));
        } catch (DERDecodingException | IOException | RuntimeException e) { //NOPMD
            return null;
        }
    }

    /**
     * {@inheritDoc}
     *
     * The key is that of {@link #getKey}, prepared by {@link #prepareContentEncryptionKey}, and the
     * AlgorithmSuiteSecurityEvent describes the prepared key: the key that will be used.
     */
    @Override
    public Key getContentEncryptionKey(String algorithmURI, String correlationID) throws XMLSecurityException {
        if (correlationID == null) {
            throw new IllegalArgumentException("correlationID must not be null");
        }
        testAndSetInvocation();
        try {
            Key key = getKey(algorithmURI, XMLSecurityConstants.Enc, correlationID);
            if (key != null) {
                key = prepareContentEncryptionKey(key, algorithmURI);
            }
            registerKeyAlgorithmSuiteSecurityEvent(key, algorithmURI, XMLSecurityConstants.Enc, correlationID);
            return key;
        } finally {
            unsetInvocation();
        }
    }

    /**
     * Prepares the key of this token for direct use as the content encryption key of the given
     * algorithm. This implementation returns the key as it is.
     *
     * @param key the key of this token
     * @param algorithmURI the content encryption algorithm
     * @return the key to decrypt the content with
     * @throws XMLSecurityException if the key cannot be prepared
     */
    protected Key prepareContentEncryptionKey(Key key, String algorithmURI) throws XMLSecurityException {
        return key;
    }

    private void registerKeyAlgorithmSuiteSecurityEvent(Key key, String algorithmURI,
                                                        XMLSecurityConstants.AlgorithmUsage algorithmUsage,
                                                        String correlationID) throws XMLSecurityException {
        if (key == null || this.inboundSecurityContext == null) {
            return;
        }
        AlgorithmSuiteSecurityEvent algorithmSuiteSecurityEvent = new AlgorithmSuiteSecurityEvent();
        algorithmSuiteSecurityEvent.setAlgorithmURI(algorithmURI);
        algorithmSuiteSecurityEvent.setAlgorithmUsage(algorithmUsage);
        algorithmSuiteSecurityEvent.setCorrelationID(correlationID);

        if (SecurityTokenConstants.DerivedKeyToken.equals(getTokenType())) {
            algorithmSuiteSecurityEvent.setDerivedKey(true);
        }
        if (key instanceof RSAKey) {
            algorithmSuiteSecurityEvent.setKeyLength(((RSAKey) key).getModulus().bitLength());
        } else if (key instanceof DSAKey) {
            algorithmSuiteSecurityEvent.setKeyLength(((DSAKey) key).getParams().getP().bitLength());
        } else if (key instanceof ECKey) {
            algorithmSuiteSecurityEvent.setKeyLength(((ECKey) key).getParams().getOrder().bitLength());
        } else if (key instanceof SecretKey) {
            algorithmSuiteSecurityEvent.setKeyLength(key.getEncoded().length * 8);
        } else if (key instanceof PrivateKey && mlKemKeyLength(key) > 0) {
            // ML-KEM (FIPS 203) has no classical key size: report its parameter set
            algorithmSuiteSecurityEvent.setKeyLength(mlKemKeyLength(key));
        } else {
            throw new XMLSecurityException("java.security.UnknownKeyType",
                                           new Object[] {key.getClass().getName()});
        }
        this.inboundSecurityContext.registerSecurityEvent(algorithmSuiteSecurityEvent);
    }

    protected PublicKey getPubKey(String algorithmURI, XMLSecurityConstants.AlgorithmUsage algorithmUsage,
                                  String correlationID) throws XMLSecurityException {
        return getPublicKey();
    }

    @Override
    public final PublicKey getPublicKey(String algorithmURI, XMLSecurityConstants.AlgorithmUsage algorithmUsage,
                                        String correlationID) throws XMLSecurityException {
        if (correlationID == null) {
            throw new IllegalArgumentException("correlationID must not be null");
        }
        testAndSetInvocation();
        try {
            PublicKey publicKey = getPubKey(algorithmURI, algorithmUsage, correlationID);
            if (publicKey != null && this.inboundSecurityContext != null) {
                AlgorithmSuiteSecurityEvent algorithmSuiteSecurityEvent = new AlgorithmSuiteSecurityEvent();
                algorithmSuiteSecurityEvent.setAlgorithmURI(algorithmURI);
                algorithmSuiteSecurityEvent.setAlgorithmUsage(algorithmUsage);
                algorithmSuiteSecurityEvent.setCorrelationID(correlationID);
                if (publicKey instanceof RSAKey) {
                    algorithmSuiteSecurityEvent.setKeyLength(((RSAKey) publicKey).getModulus().bitLength());
                } else if (publicKey instanceof DSAKey) {
                    algorithmSuiteSecurityEvent.setKeyLength(((DSAKey) publicKey).getParams().getP().bitLength());
                } else if (publicKey instanceof ECKey) {
                    algorithmSuiteSecurityEvent.setKeyLength(((ECKey) publicKey).getParams().getOrder().bitLength());
                } else if (mlDsaKeyLength(publicKey) > 0) {
                    // ML-DSA (FIPS 204) has no classical key size: report its parameter set
                    algorithmSuiteSecurityEvent.setKeyLength(mlDsaKeyLength(publicKey));
                } else if (edDsaKeyLength(publicKey) > 0) {
                    algorithmSuiteSecurityEvent.setKeyLength(edDsaKeyLength(publicKey));
                } else {
                    throw new XMLSecurityException("java.security.UnknownKeyType",
                                                   new Object[] {publicKey.getClass().getName()});
                }
                inboundSecurityContext.registerSecurityEvent(algorithmSuiteSecurityEvent);
            }
            return publicKey;
        } finally {
            unsetInvocation();
        }
    }

    @Override
    public void verify() throws XMLSecurityException {
    }

    @Override
    public List<InboundSecurityToken> getWrappedTokens() {
        return Collections.unmodifiableList(wrappedTokens);
    }

    @Override
    public void addWrappedToken(InboundSecurityToken inboundSecurityToken) {
        wrappedTokens.add(inboundSecurityToken);
    }

    @Override
    public void addTokenUsage(SecurityTokenConstants.TokenUsage tokenUsage) throws XMLSecurityException {
        testAndSetInvocation();
        if (!this.tokenUsages.contains(tokenUsage)) {
            this.tokenUsages.add(tokenUsage);
        }
        if (getKeyWrappingToken() != null) {
            getKeyWrappingToken().addTokenUsage(tokenUsage);
        }
        unsetInvocation();
    }

    @Override
    public InboundSecurityToken getKeyWrappingToken() throws XMLSecurityException {
        return keyWrappingToken;
    }

    public void setKeyWrappingToken(InboundSecurityToken keyWrappingToken) {
        this.keyWrappingToken = keyWrappingToken;
    }

    @Override
    public boolean isIncludedInMessage() {
        return includedInMessage;
    }

}
