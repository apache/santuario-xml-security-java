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
package org.apache.xml.security.stax.impl.processor.input;

import jakarta.xml.bind.JAXBElement;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Base64;
import java.util.Deque;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

import org.apache.xml.security.algorithms.JCEMapper;
import org.apache.xml.security.binding.xmldsig.DigestMethodType;
import org.apache.xml.security.binding.xmldsig.KeyInfoType;
import org.apache.xml.security.binding.xmlenc.CipherValueType;
import org.apache.xml.security.binding.xmlenc.EncryptedKeyType;
import org.apache.xml.security.binding.xmlenc11.MGFType;
import org.apache.xml.security.binding.xop.Include;
import org.apache.xml.security.encryption.XMLCipherUtil;
import org.apache.xml.security.encryption.keys.content.derivedKey.KeyDerivationMethodImpl;
import org.apache.xml.security.encryption.params.KeyDerivationParameters;
import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.ext.AbstractInputSecurityHeaderHandler;
import org.apache.xml.security.stax.ext.InboundSecurityContext;
import org.apache.xml.security.stax.ext.InputProcessorChain;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.ext.XMLSecurityUtils;
import org.apache.xml.security.stax.ext.stax.XMLSecEvent;
import org.apache.xml.security.stax.impl.securityToken.AbstractInboundSecurityToken;
import org.apache.xml.security.stax.impl.util.IDGenerator;
import org.apache.xml.security.stax.securityEvent.AlgorithmSuiteSecurityEvent;
import org.apache.xml.security.stax.securityEvent.EncryptedKeyTokenSecurityEvent;
import org.apache.xml.security.stax.securityToken.InboundSecurityToken;
import org.apache.xml.security.stax.securityToken.SecurityTokenConstants;
import org.apache.xml.security.stax.securityToken.SecurityTokenFactory;
import org.apache.xml.security.stax.securityToken.SecurityTokenProvider;
import org.apache.xml.security.utils.EncryptionConstants;
import org.apache.xml.security.utils.KeyUtils;
import org.apache.xml.security.utils.XMLUtils;
import org.w3c.dom.Element;

/**
 * An input handler for the EncryptedKey XML Structure
 *
 */
public class XMLEncryptedKeyInputHandler extends AbstractInputSecurityHeaderHandler {

    private static final transient Logger LOG = System.getLogger(XMLEncryptedKeyInputHandler.class.getName());

    /**
     * Length in bits of the random key used in place of an EncryptedKey that cannot be unwrapped,
     * when the algorithm the key is used with does not define a key length.
     */
    private static final int DEFAULT_FAKE_KEY_LENGTH = 256;

    @Override
    public void handle(final InputProcessorChain inputProcessorChain, final XMLSecurityProperties securityProperties,
                       final Deque<XMLSecEvent> eventQueue, final Integer index) throws XMLSecurityException {
        @SuppressWarnings("unchecked")
        final EncryptedKeyType encryptedKeyType =
                ((JAXBElement<EncryptedKeyType>) parseStructure(eventQueue, index, securityProperties)).getValue();

        final XMLSecEvent responsibleXMLSecStartXMLEvent = getResponsibleStartXMLEvent(eventQueue, index);

        handle(inputProcessorChain, encryptedKeyType, responsibleXMLSecStartXMLEvent, securityProperties);
    }

    public void handle(final InputProcessorChain inputProcessorChain,
                       final EncryptedKeyType encryptedKeyType,
                       final XMLSecEvent responsibleXMLSecStartXMLEvent,
                       final XMLSecurityProperties securityProperties) throws XMLSecurityException {

        if (encryptedKeyType.getEncryptionMethod() == null
            || encryptedKeyType.getEncryptionMethod().getAlgorithm() == null) {
            throw new XMLSecurityException("stax.encryption.noEncAlgo");
        }

        if (encryptedKeyType.getId() == null) {
            encryptedKeyType.setId(IDGenerator.generateID(null));
        }

        final InboundSecurityContext inboundSecurityContext = inputProcessorChain.getSecurityContext();

        final SecurityTokenProvider<InboundSecurityToken> securityTokenProvider =
                new SecurityTokenProvider<InboundSecurityToken>() {

            private AbstractInboundSecurityToken securityToken;

            @Override
            public InboundSecurityToken getSecurityToken() throws XMLSecurityException {

                if (this.securityToken != null) {
                    return this.securityToken;
                }

                this.securityToken = new AbstractInboundSecurityToken(
                        inboundSecurityContext, encryptedKeyType.getId(),
                        SecurityTokenConstants.KeyIdentifier_EncryptedKey, true) {

                    private byte[] decryptedKey;

                    @Override
                    public Key getKey(String algorithmURI, XMLSecurityConstants.AlgorithmUsage algorithmUsage, String correlationID)
                            throws XMLSecurityException {
                        Key key = getSecretKey().get(algorithmURI);
                        if (key != null) {
                            return key;
                        }

                        String algoFamily = JCEMapper.getJCEKeyAlgorithmFromURI(algorithmURI);
                        key = new SecretKeySpec(getSecret(this, correlationID, algorithmURI), algoFamily);
                        setSecretKey(algorithmURI, key);
                        return key;
                    }

                    @Override
                    protected Key prepareContentEncryptionKey(Key key, String algorithmURI) throws XMLSecurityException {
                        // The key is itself the content key: it must not reveal its length
                        return new SecretKeySpec(matchKeyLength(key.getEncoded(), algorithmURI), key.getAlgorithm());
                    }

                    @Override
                    public InboundSecurityToken getKeyWrappingToken() throws XMLSecurityException {
                        return getWrappingSecurityToken(this);
                    }

                    @Override
                    public SecurityTokenConstants.TokenType getTokenType() {
                        return SecurityTokenConstants.EncryptedKeyToken;
                    }

                    private InboundSecurityToken wrappingSecurityToken;

                    private InboundSecurityToken getWrappingSecurityToken(InboundSecurityToken wrappedSecurityToken)
                            throws XMLSecurityException {
                        if (wrappingSecurityToken != null) {
                            return this.wrappingSecurityToken;
                        }
                        KeyInfoType keyInfoType = encryptedKeyType.getKeyInfo();
                        this.wrappingSecurityToken = SecurityTokenFactory.getInstance().getSecurityToken(
                                keyInfoType,
                                SecurityTokenConstants.KeyUsage_Decryption,
                                securityProperties,
                                inboundSecurityContext
                        );
                        this.wrappingSecurityToken.addWrappedToken(wrappedSecurityToken);

                        return this.wrappingSecurityToken;
                    }

                    private byte[] getSecret(InboundSecurityToken wrappedSecurityToken, String correlationID,
                                             String symmetricAlgorithmURI) throws XMLSecurityException {

                        if (this.decryptedKey != null) {
                            return this.decryptedKey;
                        }

                        String algorithmURI = encryptedKeyType.getEncryptionMethod().getAlgorithm();
                        if (algorithmURI == null) {
                            throw new XMLSecurityException("stax.encryption.noEncAlgo");
                        }

                        final InboundSecurityToken wrappingSecurityToken = getWrappingSecurityToken(wrappedSecurityToken);
                        XMLSecurityConstants.AlgorithmUsage algorithmUsage =
                                wrappingSecurityToken.isAsymmetric()
                                        ? XMLSecurityConstants.Asym_Key_Wrap : XMLSecurityConstants.Sym_Key_Wrap;

                        if (EncryptionConstants.ALGO_ID_KEYTRANSPORT_GENERIC_HYBRID.equals(algorithmURI)) {
                            return this.decryptedKey = getGenericHybridSecret(
                                    wrappingSecurityToken, correlationID, algorithmUsage, symmetricAlgorithmURI);
                        }

                        // ML-KEM is only accepted nested inside GenericHybridCipherMethod, never as
                        // the top-level EncryptionMethod algorithm of an EncryptedKey
                        KeyUtils.validateNotKemAlgorithm(algorithmURI);

                        String jceName = JCEMapper.translateURItoJCEID(algorithmURI);
                        String jceProvider = JCEMapper.getJCEProviderFromURI(algorithmURI);
                        if (jceName == null) {
                            throw new XMLSecurityException("algorithms.NoSuchMap",
                                                           new Object[] {algorithmURI});
                        }

                        Cipher cipher;
                        try {
                            if (jceProvider == null) {
                                cipher = Cipher.getInstance(jceName);
                            } else {
                                cipher = Cipher.getInstance(jceName, jceProvider);
                            }
                            if (XMLSecurityConstants.NS_XENC11_RSAOAEP.equals(algorithmURI) ||
                                    XMLSecurityConstants.NS_XENC_RSAOAEPMGF1P.equals(algorithmURI)) {

                                final DigestMethodType digestMethodType =
                                        XMLSecurityUtils.getQNameType(encryptedKeyType.getEncryptionMethod().getContent(), XMLSecurityConstants.TAG_dsig_DigestMethod);
                                String jceDigestAlgorithm = "SHA-1";
                                if (digestMethodType != null) {
                                    AlgorithmSuiteSecurityEvent algorithmSuiteSecurityEvent = new AlgorithmSuiteSecurityEvent();
                                    algorithmSuiteSecurityEvent.setAlgorithmURI(digestMethodType.getAlgorithm());
                                    algorithmSuiteSecurityEvent.setAlgorithmUsage(XMLSecurityConstants.EncDig);
                                    algorithmSuiteSecurityEvent.setCorrelationID(correlationID);
                                    inboundSecurityContext.registerSecurityEvent(algorithmSuiteSecurityEvent);

                                    jceDigestAlgorithm = JCEMapper.translateURItoJCEID(digestMethodType.getAlgorithm());
                                    if (jceDigestAlgorithm == null) {
                                        throw new XMLSecurityException("algorithms.NoSuchMap",
                                                                       new Object[] {digestMethodType.getAlgorithm()});
                                    }
                                }

                                PSource.PSpecified pSource = PSource.PSpecified.DEFAULT;
                                final byte[] oaepParams =
                                        XMLSecurityUtils.getQNameType(encryptedKeyType.getEncryptionMethod().getContent(), XMLSecurityConstants.TAG_xenc_OAEPparams);
                                if (oaepParams != null) {
                                    pSource = new PSource.PSpecified(oaepParams);
                                }

                                MGF1ParameterSpec mgfParameterSpec = new MGF1ParameterSpec("SHA-1");
                                final MGFType mgfType =
                                        XMLSecurityUtils.getQNameType(encryptedKeyType.getEncryptionMethod().getContent(), XMLSecurityConstants.TAG_xenc11_MGF);
                                if (mgfType != null) {
                                    String jceMGFAlgorithm = JCEMapper.translateURItoJCEID(mgfType.getAlgorithm());
                                    if (jceMGFAlgorithm == null) {
                                        throw new XMLSecurityException("algorithms.NoSuchMap",
                                                                       new Object[] {mgfType.getAlgorithm()});
                                    }
                                    mgfParameterSpec = new MGF1ParameterSpec(jceMGFAlgorithm);
                                }
                                OAEPParameterSpec oaepParameterSpec = new OAEPParameterSpec(jceDigestAlgorithm, "MGF1", mgfParameterSpec, pSource);
                                cipher.init(Cipher.UNWRAP_MODE, wrappingSecurityToken.getSecretKey(algorithmURI, algorithmUsage, correlationID), oaepParameterSpec);
                            } else {
                                cipher.init(Cipher.UNWRAP_MODE, wrappingSecurityToken.getSecretKey(algorithmURI, algorithmUsage, correlationID));
                            }
                            if (encryptedKeyType.getCipherData() == null
                                    || encryptedKeyType.getCipherData().getCipherValue() == null
                                    || encryptedKeyType.getCipherData().getCipherValue().getContent() == null
                                    || encryptedKeyType.getCipherData().getCipherValue().getContent().isEmpty()) {
                                throw new XMLSecurityException("stax.encryption.noCipherValue");
                            }
                        } catch (NoSuchPaddingException | NoSuchAlgorithmException | InvalidAlgorithmParameterException
                                | InvalidKeyException | NoSuchProviderException e) {
                            throw new XMLSecurityException(e);
                        }

                        byte[] encryptedBytes = getEncryptedBytes(encryptedKeyType.getCipherData().getCipherValue());
                        byte[] sha1Bytes = generateDigest(encryptedBytes);
                        String sha1Identifier = XMLUtils.encodeToString(sha1Bytes);
                        super.setSha1Identifier(sha1Identifier);

                        try {
                            Key key = cipher.unwrap(encryptedBytes,
                                    jceName,
                                    Cipher.SECRET_KEY);
                            return this.decryptedKey = key.getEncoded();
                        } catch (IllegalStateException e) {
                            throw new XMLSecurityException(e);
                        } catch (Exception e) {
                            LOG.log(Level.WARNING, "Unwrapping of the encrypted key failed with error: "
                                + e.getMessage() + ". Generating a faked one to mitigate timing attacks.");

                            this.decryptedKey = generateFakeKey(symmetricAlgorithmURI);
                            return this.decryptedKey;
                        }
                    }

                    /**
                     * Decapsulate/unwrap a CEK transported via KEM-based (Generic Hybrid Cipher) key
                     * transport, per https://www.w3.org/TR/xmlsec-generic-hybrid/ (see SANTUARIO-633).
                     * The {@code ghc:GenericHybridCipherMethod} element has no JAXB binding, so it is
                     * read back as a raw DOM {@link Element} from the wildcard EncryptionMethod content
                     * and parsed with the same DOM classes ({@link KeyDerivationMethodImpl},
                     * {@link XMLCipherUtil}) used by the DOM {@code XMLCipher} API for the same structure.
                     */
                    private byte[] getGenericHybridSecret(InboundSecurityToken wrappingSecurityToken, String correlationID,
                                                           XMLSecurityConstants.AlgorithmUsage algorithmUsage,
                                                           String symmetricAlgorithmURI) throws XMLSecurityException {
                        try {
                            Element genericHybridCipherMethodElement = findAnyElement(
                                    encryptedKeyType.getEncryptionMethod().getContent(),
                                    XMLSecurityConstants.TAG_ghc_GenericHybridCipherMethod);
                            if (genericHybridCipherMethodElement == null) {
                                throw new XMLSecurityException("stax.unsupportedKeyTransp");
                            }

                            Element keyEncapsulationMethodElement = XMLUtils.selectNode(
                                    genericHybridCipherMethodElement.getFirstChild(), XMLSecurityConstants.NS_GHC,
                                    "KeyEncapsulationMethod", 0);
                            Element dataEncapsulationMethodElement = XMLUtils.selectNode(
                                    genericHybridCipherMethodElement.getFirstChild(), XMLSecurityConstants.NS_GHC,
                                    "DataEncapsulationMethod", 0);
                            if (keyEncapsulationMethodElement == null || dataEncapsulationMethodElement == null) {
                                throw new XMLSecurityException("stax.unsupportedKeyTransp");
                            }

                            String kemAlgorithm = keyEncapsulationMethodElement.getAttributeNS(null, "Algorithm");
                            String dataEncapsulationAlgorithm = dataEncapsulationMethodElement.getAttributeNS(null, "Algorithm");

                            Element keyDerivationMethodElement = XMLUtils.selectNode(
                                    keyEncapsulationMethodElement.getFirstChild(), XMLSecurityConstants.NS_XMLENC11,
                                    "KeyDerivationMethod", 0);
                            if (keyDerivationMethodElement == null) {
                                throw new XMLSecurityException("stax.unsupportedKeyTransp");
                            }

                            int wrapKeyBitLength = KeyUtils.getAESKeyBitSizeForWrapAlgorithm(dataEncapsulationAlgorithm);
                            // the derived key length comes from DataEncapsulationMethod; an optional ghc:KeyLen
                            // must agree with it, as on the DOM side
                            Element keyLenElement = XMLUtils.selectNode(
                                    keyEncapsulationMethodElement.getFirstChild(), XMLSecurityConstants.NS_GHC,
                                    "KeyLen", 0);
                            if (keyLenElement != null) {
                                validateKeyLen(keyLenElement, wrapKeyBitLength / 8);
                            }
                            KeyDerivationMethodImpl keyDerivationMethod = new KeyDerivationMethodImpl(keyDerivationMethodElement, null);
                            KeyDerivationParameters kdp = XMLCipherUtil.constructKeyDerivationParameter(keyDerivationMethod, wrapKeyBitLength);

                            // reject an unsupported KEM before getSecretKey() reports it in an AlgorithmSuiteSecurityEvent
                            KeyUtils.validateKemAlgorithm(kemAlgorithm);
                            Key wrapKeyToken = wrappingSecurityToken.getSecretKey(kemAlgorithm, algorithmUsage, correlationID);
                            if (!(wrapKeyToken instanceof PrivateKey)) {
                                throw new XMLSecurityException("stax.unsupportedKeyTransp");
                            }

                            if (encryptedKeyType.getCipherData() == null
                                    || encryptedKeyType.getCipherData().getCipherValue() == null
                                    || encryptedKeyType.getCipherData().getCipherValue().getContent() == null
                                    || encryptedKeyType.getCipherData().getCipherValue().getContent().isEmpty()) {
                                throw new XMLSecurityException("stax.encryption.noCipherValue");
                            }

                            byte[] encryptedBytes = getEncryptedBytes(encryptedKeyType.getCipherData().getCipherValue());
                            byte[] sha1Bytes = generateDigest(encryptedBytes);
                            String sha1Identifier = XMLUtils.encodeToString(sha1Bytes);
                            super.setSha1Identifier(sha1Identifier);

                            // a missing KEM API or a CipherValue shorter than the encapsulation is an error;
                            // ML-KEM decapsulation itself does not fail for a wrong ciphertext or key, so only
                            // the unwrap below can and gets the faked key. The KEM and the key-wrap algorithm
                            // use the JCE provider configured for their URI, if any, as every other algorithm
                            // in the StAX stack does
                            KeyUtils.KemDecapsulation kemResult = KeyUtils.kemDecapsulate(
                                    (PrivateKey) wrapKeyToken, kemAlgorithm, encryptedBytes, kdp,
                                    JCEMapper.getJCEProviderFromURI(kemAlgorithm));
                            String jceWrapId = JCEMapper.translateURItoJCEID(dataEncapsulationAlgorithm);
                            String jceWrapProvider = JCEMapper.getJCEProviderFromURI(dataEncapsulationAlgorithm);
                            Cipher cipher;
                            try {
                                cipher = jceWrapProvider == null
                                    ? Cipher.getInstance(jceWrapId) : Cipher.getInstance(jceWrapId, jceWrapProvider);
                            } catch (GeneralSecurityException e) {
                                // a missing or unsuitable provider is a configuration error, not a failed unwrap
                                throw new XMLSecurityException(e);
                            }
                            try {
                                cipher.init(Cipher.UNWRAP_MODE, kemResult.getWrapKey());
                                Key key = cipher.unwrap(kemResult.getWrappedKey(), "AES", Cipher.SECRET_KEY);
                                return key.getEncoded();
                            } catch (GeneralSecurityException e) {
                                LOG.log(Level.WARNING, "Unwrapping of the encrypted key failed with error: "
                                    + e.getMessage() + ". Generating a faked one to mitigate timing attacks.");

                                return generateFakeKey(symmetricAlgorithmURI);
                            }
                        } catch (XMLSecurityException e) {
                            throw e;
                        } catch (Exception e) {
                            throw new XMLSecurityException(e);
                        }
                    }

                    private void validateKeyLen(Element keyLenElement, int expectedKeyLen) throws XMLSecurityException {
                        String text = keyLenElement.getTextContent();
                        int keyLen;
                        try {
                            keyLen = text == null ? -1 : Integer.parseInt(text.trim());
                        } catch (NumberFormatException e) {
                            keyLen = -1;
                        }
                        if (keyLen != expectedKeyLen) {
                            throw new XMLSecurityException("KeyDerivation.InvalidParameter",
                                    new Object[] {EncryptionConstants._TAG_KEYLEN});
                        }
                    }

                    private Element findAnyElement(List<Object> content, javax.xml.namespace.QName qname) {
                        for (Object o : content) {
                            if (o instanceof Element) {
                                Element el = (Element) o;
                                if (qname.getNamespaceURI().equals(el.getNamespaceURI())
                                        && qname.getLocalPart().equals(el.getLocalName())) {
                                    return el;
                                }
                            }
                        }
                        return null;
                    }
                };
                this.securityToken.setElementPath(responsibleXMLSecStartXMLEvent.getElementPath());
                this.securityToken.setXMLSecEvent(responsibleXMLSecStartXMLEvent);
                return this.securityToken;
            }

            private byte[] getEncryptedBytes(CipherValueType cipherValue) throws XMLSecurityException {

                StringBuilder sb = new StringBuilder();

                for (Object obj : cipherValue.getContent()) {
                    if (obj instanceof String) {
                        sb.append((String)obj);
                    } else if (obj instanceof JAXBElement<?>) {
                        JAXBElement<?> element = (JAXBElement<?>)obj;
                        if (XMLSecurityConstants.TAG_XOP_INCLUDE.equals(element.getName())) {
                            Include include = (Include)element.getValue();
                            if (include != null && include.getHref() != null && include.getHref().startsWith("cid:")) {
                                return getBytesFromAttachment(include.getHref(), securityProperties);
                            }
                        }
                    }
                }

                try {
                    return Base64.getMimeDecoder().decode(sb.toString());
                } catch (IllegalArgumentException e) {
                    throw new XMLSecurityException(e);
                }
            }

            @Override
            public String getId() {
                return encryptedKeyType.getId();
            }
        };

        //register the key token for decryption:
        inboundSecurityContext.registerSecurityTokenProvider(encryptedKeyType.getId(), securityTokenProvider);

        //fire a tokenSecurityEvent
        EncryptedKeyTokenSecurityEvent tokenSecurityEvent = new EncryptedKeyTokenSecurityEvent();
        tokenSecurityEvent.setSecurityToken(securityTokenProvider.getSecurityToken());
        tokenSecurityEvent.setCorrelationID(encryptedKeyType.getId());
        inboundSecurityContext.registerSecurityEvent(tokenSecurityEvent);

        //if this EncryptedKey structure contains a reference list, delegate it to a subclass
        if (encryptedKeyType.getReferenceList() != null) {
            handleReferenceList(inputProcessorChain, encryptedKeyType, securityProperties);
        }
    }

    private byte[] generateDigest(byte[] inputBytes) throws XMLSecurityException {
        try {
            return MessageDigest.getInstance("SHA-1").digest(inputBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new XMLSecurityException(e);
        }
    }

    /**
     * Generates a random key to use in place of an EncryptedKey that could not be unwrapped, so
     * that a failed unwrap is not distinguishable from a wrong key.
     *
     * @param symmetricAlgorithmURI the algorithm the unwrapped key is for
     * @return a random key of the length of that algorithm, or of {@value #DEFAULT_FAKE_KEY_LENGTH}
     *         bits for an algorithm without a fixed key length
     */
    private static byte[] generateFakeKey(String symmetricAlgorithmURI) throws XMLSecurityException {
        int keyLength = JCEMapper.getKeyLengthFromURI(symmetricAlgorithmURI);
        if (keyLength <= 0) {
            // e.g. HMAC algorithms, which accept a key of any length: an empty
            // key would fail in a way a wrong key of normal length does not
            keyLength = DEFAULT_FAKE_KEY_LENGTH;
        }
        return XMLSecurityConstants.generateBytes(keyLength / 8);
    }

    /**
     * Prepare the key an EncryptedKey yielded for direct use with the given algorithm, without
     * telling the sender whether the key transport decryption succeeded.
     *
     * A failed key unwrap is answered with a random key of the length the algorithm requires.
     * An unwrap that succeeds but yields a key of some other length must be answered the same
     * way: rejecting it would reveal that the private key operation produced a well-formed
     * plaintext, which is the signal a Bleichenbacher-style attack on the key transport looks for,
     * and the sender can provoke it at will by choosing the EncryptedData algorithm.
     *
     * This applies only where the EncryptedKey's key is itself the content key. A key used as
     * input to key derivation need not have the length of the derived key's algorithm, and a key
     * from any other token or source carries no such signal.
     */
    public static byte[] matchKeyLength(byte[] secret, String algorithmURI) throws XMLSecurityException {
        int keyLength = JCEMapper.getKeyLengthFromURI(algorithmURI);
        if (keyLength > 0 && secret.length * 8 != keyLength) {
            LOG.log(Level.DEBUG, "The key recovered from the EncryptedKey does not match {0}", algorithmURI);
            return XMLSecurityConstants.generateBytes(keyLength / 8);
        }
        return secret;
    }

    protected void handleReferenceList(final InputProcessorChain inputProcessorChain,
                                       final EncryptedKeyType encryptedKeyType,
                                       final XMLSecurityProperties securityProperties) throws XMLSecurityException {
        // do nothing
    }

    protected byte[] getBytesFromAttachment(String xopUri, final XMLSecurityProperties securityProperties) throws XMLSecurityException {
        throw new XMLSecurityException("errorMessages.NotYetImplementedException");
    }

    /*
    <xenc:EncryptedKey xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Id="EncKeyId-1483925398">
        <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5" />
        <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            <wsse:SecurityTokenReference xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
                <wsse:KeyIdentifier EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"
                    ValueType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509SubjectKeyIdentifier">pHoiKNGY2YsLBKxwIV+jURt858M=</wsse:KeyIdentifier>
                </wsse:SecurityTokenReference>
        </ds:KeyInfo>
        <xenc:CipherData>
            <xenc:CipherValue>Khsa9SN3ALNXOgGDKOqihvfwGsXb9QN/q4Fpi9uuThgz+3D4oRSMkrGSPCqwG13vddvHywGAA/XNbWNT+5Xivz3lURCDCc2H/92YlXXo/crQNJnPlLrLZ81bGOzbNo7lnYQBLp/77K7b1bhldZAeV9ZfEW7DjbOMZ+k1dnDCu3A=</xenc:CipherValue>
        </xenc:CipherData>
        <xenc:ReferenceList>
            <xenc:DataReference URI="#EncDataId-1612925417" />
        </xenc:ReferenceList>
    </xenc:EncryptedKey>
     */
}
