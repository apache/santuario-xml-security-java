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
package org.apache.xml.security.keys.content;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Map;

import org.apache.xml.security.exceptions.DERDecodingException;
import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.DERDecoderUtils;
import org.apache.xml.security.utils.Signature11ElementProxy;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * Provides content model support for the <code>dsig11:DEREncodedKeyvalue</code> element.
 *
 */
public class DEREncodedKeyValue extends Signature11ElementProxy implements KeyInfoContent {

    private static final Logger LOG = System.getLogger(DEREncodedKeyValue.class.getName());

    /** JCA algorithm key types supported by this implementation. */
    private static final String[] supportedKeyTypes = { "RSA", "DSA", "EC",
            "DiffieHellman", "DH", "XDH", "X25519", "X448",
            "EdDSA", "Ed25519", "Ed448",
            "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
            "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
            "RSASSA-PSS"};

    /**
     * The JCA key types to decode a key with, by the algorithm OID of its SubjectPublicKeyInfo. A
     * KeyFactory of another type may accept the encoding of a key that is not of its type: the DSA
     * KeyFactory, for one, does not check the OID, and decodes for example an X448 key whose bytes
     * start with a DER INTEGER as a DSA key.
     */
    private static final Map<String, String[]> KEY_TYPES_BY_OID = Map.ofEntries(
            Map.entry("1.2.840.113549.1.1.1", new String[] {"RSA"}),
            Map.entry("1.2.840.113549.1.1.10", new String[] {"RSASSA-PSS"}),
            Map.entry("1.2.840.10040.4.1", new String[] {"DSA"}),
            Map.entry("1.2.840.10045.2.1", new String[] {"EC"}),
            Map.entry("1.2.840.113549.1.3.1", new String[] {"DiffieHellman", "DH"}),
            Map.entry("1.2.840.10046.2.1", new String[] {"DiffieHellman", "DH"}),
            Map.entry("1.3.101.110", new String[] {"X25519", "XDH"}),
            Map.entry("1.3.101.111", new String[] {"X448", "XDH"}),
            Map.entry("1.3.101.112", new String[] {"Ed25519", "EdDSA"}),
            Map.entry("1.3.101.113", new String[] {"Ed448", "EdDSA"}),
            Map.entry("2.16.840.1.101.3.4.3.17", new String[] {"ML-DSA-44", "ML-DSA"}),
            Map.entry("2.16.840.1.101.3.4.3.18", new String[] {"ML-DSA-65", "ML-DSA"}),
            Map.entry("2.16.840.1.101.3.4.3.19", new String[] {"ML-DSA-87", "ML-DSA"}));

    /**
     * Constructor DEREncodedKeyValue
     *
     * @param element
     * @param baseURI
     * @throws XMLSecurityException
     */
    public DEREncodedKeyValue(Element element, String baseURI) throws XMLSecurityException {
        super(element, baseURI);
    }

    /**
     * Constructor DEREncodedKeyValue
     *
     * @param doc
     * @param publicKey
     * @throws XMLSecurityException
     */
    public DEREncodedKeyValue(Document doc, PublicKey publicKey) throws XMLSecurityException {
        super(doc);

        this.addBase64Text(getEncodedDER(publicKey));
    }

    /**
     * Constructor DEREncodedKeyValue
     *
     * @param doc
     * @param encodedKey
     */
    public DEREncodedKeyValue(Document doc, byte[] encodedKey) {
        super(doc);

        this.addBase64Text(encodedKey);
    }

    /**
     * Sets the <code>Id</code> attribute
     *
     * @param id ID
     */
    public void setId(String id) {
        setLocalIdAttribute(Constants._ATT_ID, id);
    }

    /**
     * Returns the <code>Id</code> attribute
     *
     * @return the <code>Id</code> attribute
     */
    public String getId() {
        return getLocalAttribute(Constants._ATT_ID);
    }

    /** {@inheritDoc} */
    @Override
    public String getBaseLocalName() {
        return Constants._TAG_DERENCODEDKEYVALUE;
    }

    /**
     * Method getPublicKey
     *
     * @return the public key
     * @throws XMLSecurityException
     */
    public PublicKey getPublicKey() throws XMLSecurityException {
        return decodePublicKey(getBytesFromTextChild());
    }

    /**
     * Decodes the DER-encoded SubjectPublicKeyInfo of a {@code dsig11:DEREncodedKeyValue}.
     *
     * @param encodedKey the DER encoding of the public key
     * @return the public key
     * @throws XMLSecurityException if no supported key type can decode it
     */
    public static PublicKey decodePublicKey(byte[] encodedKey) throws XMLSecurityException {
        // Decode the key with the key type its algorithm OID names, if known. Otherwise iterate
        // over the supported key types until one produces a public key.
        String algorithmOID = getAlgorithmOID(encodedKey);
        String[] keyTypes = algorithmOID == null ? null : KEY_TYPES_BY_OID.get(algorithmOID);
        if (keyTypes == null) {
            keyTypes = supportedKeyTypes;
        }
        for (String keyType : keyTypes) {
            try {
                KeyFactory keyFactory = KeyFactory.getInstance(keyType);
                X509EncodedKeySpec keySpec = new X509EncodedKeySpec(encodedKey);
                PublicKey publicKey = keyFactory.generatePublic(keySpec);
                if (publicKey != null) {
                    return publicKey;
                }
            } catch (NoSuchAlgorithmException | InvalidKeySpecException | RuntimeException e) {
                LOG.log(Level.DEBUG, () -> "Unable to decode DEREncodedKeyValue as key type " + keyType, e);
                // Try the next type. Some providers (e.g. BouncyCastle's XDH/EdDSA
                // KeyFactorySpi) throw an unchecked exception such as ArrayIndexOutOfBoundsException
                // instead of InvalidKeySpecException for malformed or short input, which must not
                // propagate since the encoded key here could be untrusted.
            }
        }
        throw new XMLSecurityException("DEREncodedKeyValue.UnsupportedEncodedKey");
    }

    /**
     * Returns the algorithm OID of the given SubjectPublicKeyInfo, or null if it cannot be read.
     */
    private static String getAlgorithmOID(byte[] encodedKey) {
        try (InputStream inputStream = new ByteArrayInputStream(encodedKey)) {
            return DERDecoderUtils.decodeOID(DERDecoderUtils.getAlgorithmIdBytes(inputStream));
        } catch (DERDecodingException | IOException | RuntimeException e) { //NOPMD
            // Not decodable here: leave it to the KeyFactories
            return null;
        }
    }

    /**
     * Method getEncodedDER
     *
     * @return the public key
     * @throws XMLSecurityException
     */
    protected byte[] getEncodedDER(PublicKey publicKey) throws XMLSecurityException {
        try {
            KeyFactory keyFactory = KeyFactory.getInstance(publicKey.getAlgorithm());
            X509EncodedKeySpec keySpec = keyFactory.getKeySpec(publicKey, X509EncodedKeySpec.class);
            return keySpec.getEncoded();
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            Object[] exArgs = { publicKey.getAlgorithm(), publicKey.getFormat(), publicKey.getClass().getName() };
            throw new XMLSecurityException(e, "DEREncodedKeyValue.UnsupportedPublicKey", exArgs);
        }
    }
}
