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
package org.apache.xml.security.test.dom.encryption;

import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.xml.security.algorithms.JCEMapper;
import org.apache.xml.security.encryption.EncryptedData;
import org.apache.xml.security.encryption.EncryptedKey;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.encryption.XMLEncryptionException;
import org.apache.xml.security.encryption.params.HKDFParams;
import org.apache.xml.security.encryption.params.KeyEncapsulationParameters;
import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.testutils.JDKTestUtils;
import org.apache.xml.security.utils.EncryptionConstants;
import org.apache.xml.security.utils.KeyUtils;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.w3c.dom.Text;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Tests for ML-KEM (FIPS 203) XML encryption via the DOM XMLCipher API, using the W3C
 * "XML Security: Generic Hybrid Cipher" key transport structure
 * (https://www.w3.org/TR/xmlsec-generic-hybrid/): the recipient's ML-KEM public key
 * encapsulates a shared secret (via {@code javax.crypto.KEM}), a key-wrap key is derived
 * from it with HKDF, and the content-encryption key (CEK) is AES-KeyWrap'd with that
 * derived key. {@code xenc:CipherValue} holds the concatenation of the KEM encapsulation
 * and the wrapped CEK; the KEM algorithm, key derivation method and data-encapsulation
 * (AES-KeyWrap) algorithm are all explicit, named elements under
 * {@code ghc:GenericHybridCipherMethod} rather than an opaque blob (see SANTUARIO-633).
 *
 * <p>Key pairs are generated on the fly in {@code @BeforeAll}; no pre-generated
 * key material is committed to the repository.
 */
class XMLEncryptionMLKEMTest {

    private static boolean auxiliaryProviderRegistered;
    private static boolean mlKemAvailable;

    /** Namespace of the HKDFParams / Salt / Info elements (xmldsig-more, 2021). */
    private static final String XMLDSIG_MORE_NS = "http://www.w3.org/2021/04/xmldsig-more#";

    private static Map<String, KeyPair> keyPairs = new HashMap<>();

    @BeforeAll
    static void setUp() {
        org.apache.xml.security.Init.init();

        // probe ML-KEM here rather than failing deep inside encryptKey
        try {

            // javax.crypto.KEM (JEP 452) is only available since Java SE 21 and in SE 17 MR 1
            Class.forName("javax.crypto.KEM");

            // register BC provider if ML-KEM (JEP 496) is not available
            if (Security.getProviders("KeyPairGenerator.ML-KEM") == null) {
                auxiliaryProviderRegistered = JDKTestUtils.registerAuxiliaryProvider();
            }

            for (String alg : new String[]{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}) {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance(alg);
                keyPairs.put(alg, kpg.generateKeyPair());
            }

            mlKemAvailable = true;
        } catch (Exception | LinkageError e) {
            mlKemAvailable = false;
        }
    }

    @AfterAll
    static void cleanup() {
        if (auxiliaryProviderRegistered) {
            JDKTestUtils.unregisterAuxiliaryProvider();
        }
    }

    @ParameterizedTest
    @CsvSource({
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_512  + ",ML-KEM-512",
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768  + ",ML-KEM-768",
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_1024 + ",ML-KEM-1024",
    })
    void testMLKEMEncryptDecrypt(String keyEncapsulationUri, String jcaAlgorithm) throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        PublicKey  pubKey  = keyPairs.get(jcaAlgorithm).getPublic();
        PrivateKey privKey = keyPairs.get(jcaAlgorithm).getPrivate();

        // Build a minimal XML document to encrypt
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().newDocument();
        Element root = doc.createElement("PaymentInfo");
        root.setTextContent("CardNumber:4019111111111111");
        doc.appendChild(root);

        // Generate a random AES-256 content-encryption key (CEK)
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey cek = kg.generateKey();

        // --- ENCRYPT ---
        // Encapsulate a shared secret to the recipient's ML-KEM public key, derive an
        // AES-256 key-wrap key from it via HKDF-SHA256, and wrap the CEK with that key.
        String kwAlgorithm = EncryptionConstants.ALGO_ID_KEYWRAP_AES256;
        int wrapKeyBitLength = KeyUtils.getAESKeyBitSizeForWrapAlgorithm(kwAlgorithm);
        HKDFParams kdfParams = HKDFParams.createBuilder(wrapKeyBitLength, XMLSignature.ALGO_ID_MAC_HMAC_SHA256).build();
        AlgorithmParameterSpec keyEncapsulationParameters =
                new KeyEncapsulationParameters(keyEncapsulationUri, kdfParams);

        XMLCipher keyCipher = XMLCipher.getInstance(kwAlgorithm);
        keyCipher.init(XMLCipher.WRAP_MODE, pubKey);
        EncryptedKey encryptedKey = keyCipher.encryptKey(doc, cek, keyEncapsulationParameters, null);

        // Verify the produced EncryptedKey uses the Generic Hybrid Cipher structure, not an
        // opaque flat key-transport blob
        assertEquals(EncryptionConstants.ALGO_ID_KEYTRANSPORT_GENERIC_HYBRID,
                encryptedKey.getEncryptionMethod().getAlgorithm());
        assertEquals(keyEncapsulationUri, encryptedKey.getEncryptionMethod().getKeyEncapsulationAlgorithm());
        assertEquals(kwAlgorithm, encryptedKey.getEncryptionMethod().getDataEncapsulationAlgorithm());
        assertTrue(encryptedKey.getEncryptionMethod().getKeyEncapsulationKeyLength() > 0);

        // Encrypt the document content with AES-256-GCM
        XMLCipher dataCipher = XMLCipher.getInstance(XMLCipher.AES_256_GCM);
        dataCipher.init(XMLCipher.ENCRYPT_MODE, cek);
        EncryptedData encryptedData = dataCipher.getEncryptedData();

        KeyInfo keyInfo = new KeyInfo(doc);
        keyInfo.add(encryptedKey);
        encryptedData.setKeyInfo(keyInfo);

        doc = dataCipher.doFinal(doc, root, false);

        // Serialise to bytes to simulate wire transfer
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        javax.xml.transform.Transformer t =
                javax.xml.transform.TransformerFactory.newInstance().newTransformer();
        t.transform(new javax.xml.transform.dom.DOMSource(doc),
                    new javax.xml.transform.stream.StreamResult(bos));

        // Verify the serialised XML carries the spec's element names, per
        // https://www.w3.org/TR/xmlsec-generic-hybrid/ section 6.1 "Key Transport Example"
        String serialized = bos.toString(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(serialized.contains("GenericHybridCipherMethod"), "Missing GenericHybridCipherMethod element");
        assertTrue(serialized.contains("KeyEncapsulationMethod"), "Missing KeyEncapsulationMethod element");
        assertTrue(serialized.contains("DataEncapsulationMethod"), "Missing DataEncapsulationMethod element");
        assertTrue(serialized.contains("http://www.w3.org/2010/xmlsec-ghc#generic-hybrid"),
                "Missing Generic Hybrid Cipher EncryptionMethod algorithm");

        // --- DECRYPT ---
        Document encDoc = dbf.newDocumentBuilder()
                .parse(new java.io.ByteArrayInputStream(bos.toByteArray()));

        Element encDataElem = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptedData").item(0);

        XMLCipher decryptCipher = XMLCipher.getInstance();
        decryptCipher.init(XMLCipher.DECRYPT_MODE, null);
        EncryptedData encData = decryptCipher.loadEncryptedData(encDoc, encDataElem);

        // Unwrap the CEK using the recipient's ML-KEM private key
        EncryptedKey ek = encData.getKeyInfo().itemEncryptedKey(0);
        XMLCipher unwrapCipher = XMLCipher.getInstance();
        unwrapCipher.init(XMLCipher.UNWRAP_MODE, privKey);
        Key recoveredCek = unwrapCipher.decryptKey(
                ek, encData.getEncryptionMethod().getAlgorithm());

        // Decrypt document content
        decryptCipher.init(XMLCipher.DECRYPT_MODE, recoveredCek);
        Document decryptedDoc = decryptCipher.doFinal(encDoc, encDataElem);

        Element decryptedRoot = decryptedDoc.getDocumentElement();
        assertEquals("PaymentInfo", decryptedRoot.getLocalName());
        assertEquals("CardNumber:4019111111111111", decryptedRoot.getTextContent());
    }

    @ParameterizedTest
    @CsvSource({
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_512  + ",ML-KEM-512",
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768  + ",ML-KEM-768",
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_1024 + ",ML-KEM-1024",
    })
    void testMLKEMWrongRecipientPrivateKeyFailsCleanly(String keyEncapsulationUri, String jcaAlgorithm)
            throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        PublicKey recipientAPub = keyPairs.get(jcaAlgorithm).getPublic();
        byte[] encryptedXml = encryptToRecipient(recipientAPub, keyEncapsulationUri);

        // A second, independent recipient - not the one the message was encrypted to.
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(jcaAlgorithm);
        PrivateKey wrongPrivateKey = kpg.generateKeyPair().getPrivate();

        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document encDoc = dbf.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(encryptedXml));
        Element encDataElem = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptedData").item(0);

        XMLCipher decryptCipher = XMLCipher.getInstance();
        decryptCipher.init(XMLCipher.DECRYPT_MODE, null);
        EncryptedData encData = decryptCipher.loadEncryptedData(encDoc, encDataElem);
        EncryptedKey ek = encData.getKeyInfo().itemEncryptedKey(0);

        XMLCipher unwrapCipher = XMLCipher.getInstance();
        unwrapCipher.init(XMLCipher.UNWRAP_MODE, wrongPrivateKey);

        // Decapsulating with the wrong private key yields a different shared secret (ML-KEM's
        // implicit-rejection design does not signal failure at that layer), so the derived
        // AES key-wrap key is wrong; the AES-KeyWrap integrity check then fails. The important
        // property under test is that this throws rather than silently handing back a Key
        // built from the wrong shared secret - decryptKey() must never return in this case.
        assertThrows(XMLEncryptionException.class,
                () -> unwrapCipher.decryptKey(ek, encData.getEncryptionMethod().getAlgorithm()));
    }

    @ParameterizedTest
    @CsvSource({
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_512  + ",ML-KEM-512",
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768  + ",ML-KEM-768",
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_1024 + ",ML-KEM-1024",
    })
    void testMLKEMTruncatedEncapsulationRejected(String keyEncapsulationUri, String jcaAlgorithm) throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        PrivateKey privKey = keyPairs.get(jcaAlgorithm).getPrivate();
        PublicKey pubKey = keyPairs.get(jcaAlgorithm).getPublic();
        byte[] encryptedXml = encryptToRecipient(pubKey, keyEncapsulationUri);

        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document encDoc = dbf.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(encryptedXml));

        // Truncate the EncryptedKey's CipherValue (the concatenation of the KEM encapsulation C0
        // and the AES-wrapped CEK C1) to well under half its length - shorter than any ML-KEM
        // variant's encapsulationSize() - *before* it is ever parsed into an EncryptedKey object,
        // so the corruption is guaranteed to be observed on the decrypt path.
        Element encryptedKeyElem = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptedKey").item(0);
        Element cipherValueElem = (Element) encryptedKeyElem.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "CipherValue").item(0);
        byte[] combined = Base64.getMimeDecoder().decode(cipherValueElem.getTextContent());
        byte[] truncated = java.util.Arrays.copyOf(combined, combined.length / 2);
        replaceTextContent(encDoc, cipherValueElem, Base64.getEncoder().encodeToString(truncated));

        Element encDataElem = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptedData").item(0);
        XMLCipher decryptCipher = XMLCipher.getInstance();
        decryptCipher.init(XMLCipher.DECRYPT_MODE, null);
        EncryptedData encData = decryptCipher.loadEncryptedData(encDoc, encDataElem);
        EncryptedKey ek = encData.getKeyInfo().itemEncryptedKey(0);

        XMLCipher unwrapCipher = XMLCipher.getInstance();
        unwrapCipher.init(XMLCipher.UNWRAP_MODE, privKey);

        // KeyUtils.kemDecapsulate() explicitly checks the ciphertext length against
        // encapsulationSize() and throws XMLEncryptionException("KeyEncapsulation.CiphertextTooShort")
        // rather than reading past the end of the array.
        assertThrows(XMLEncryptionException.class,
                () -> unwrapCipher.decryptKey(ek, encData.getEncryptionMethod().getAlgorithm()));
    }

    private static final String MISSING_PROVIDER = "NoSuchProviderForTest";

    /**
     * Registers ML-KEM-768 with the given JCE provider, as a JCEProvider attribute in the
     * algorithm configuration would.
     */
    private static void registerKemProvider(String provider) {
        JCEMapper.register(EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768, new JCEMapper.Algorithm(
            "ML-KEM-768", "ML-KEM-768", "KeyTransport", 0, 0, provider));
    }

    private static void assertMissingProvider(Throwable ex) {
        for (Throwable t = ex; t != null; t = t.getCause()) {
            if (t instanceof NoSuchProviderException) {
                assertTrue(t.getMessage().contains(MISSING_PROVIDER), t.getMessage());
                return;
            }
        }
        fail("Configured provider not used", ex);
    }

    /**
     * As in the StAX stack, the DOM XMLCipher takes the KEM from the JCE provider configured for
     * its algorithm URI, if any: encrypting fails if that provider is not installed.
     */
    @Test
    void testMLKEMEncryptUsesConfiguredProvider() throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        PublicKey pubKey = keyPairs.get("ML-KEM-768").getPublic();
        registerKemProvider(MISSING_PROVIDER);
        try {
            Exception e = assertThrows(Exception.class,
                () -> encryptToRecipient(pubKey, EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768));
            assertMissingProvider(e);
        } finally {
            JCEMapper.registerDefaultAlgorithms();
        }
    }

    /**
     * The decrypting side uses the configured JCE provider too: decrypting fails if that provider
     * is not installed, and works with an installed one.
     */
    @Test
    void testMLKEMDecryptUsesConfiguredProvider() throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        KeyPair kp = keyPairs.get("ML-KEM-768");
        byte[] encryptedXml = encryptToRecipient(kp.getPublic(), EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768);

        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document encDoc = dbf.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(encryptedXml));
        Element encDataElem = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptedData").item(0);
        XMLCipher decryptCipher = XMLCipher.getInstance();
        decryptCipher.init(XMLCipher.DECRYPT_MODE, null);
        EncryptedData encData = decryptCipher.loadEncryptedData(encDoc, encDataElem);
        EncryptedKey ek = encData.getKeyInfo().itemEncryptedKey(0);
        String dataAlgorithm = encData.getEncryptionMethod().getAlgorithm();

        XMLCipher unwrapCipher = XMLCipher.getInstance();
        unwrapCipher.init(XMLCipher.UNWRAP_MODE, kp.getPrivate());
        try {
            registerKemProvider(MISSING_PROVIDER);
            XMLEncryptionException e = assertThrows(XMLEncryptionException.class,
                () -> unwrapCipher.decryptKey(ek, dataAlgorithm));
            assertMissingProvider(e);

            // the provider that supplies ML-KEM here: the JDK's own, or the auxiliary one
            String installedProvider = KeyPairGenerator.getInstance("ML-KEM-768").getProvider().getName();
            registerKemProvider(installedProvider);
            assertNotNull(unwrapCipher.decryptKey(ek, dataAlgorithm));
        } finally {
            JCEMapper.registerDefaultAlgorithms();
        }
    }

    /**
     * Runs the encrypt half of the round trip for the given key encapsulation algorithm (same
     * structure as {@link #testMLKEMEncryptDecrypt}) and returns the serialised encrypted XML,
     * for tests that want to corrupt or otherwise interfere with the decrypt half.
     */
    private byte[] encryptToRecipient(PublicKey pubKey, String keyEncapsulationUri) throws Exception {
        int wrapKeyBitLength = KeyUtils.getAESKeyBitSizeForWrapAlgorithm(EncryptionConstants.ALGO_ID_KEYWRAP_AES256);
        HKDFParams kdfParams = HKDFParams.createBuilder(wrapKeyBitLength, XMLSignature.ALGO_ID_MAC_HMAC_SHA256).build();
        return encryptToRecipient(pubKey, keyEncapsulationUri, kdfParams);
    }

    private byte[] encryptToRecipient(PublicKey pubKey, String keyEncapsulationUri, HKDFParams kdfParams)
            throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().newDocument();
        Element root = doc.createElement("PaymentInfo");
        root.setTextContent("CardNumber:4019111111111111");
        doc.appendChild(root);

        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey cek = kg.generateKey();

        String kwAlgorithm = EncryptionConstants.ALGO_ID_KEYWRAP_AES256;
        AlgorithmParameterSpec keyEncapsulationParameters =
                new KeyEncapsulationParameters(keyEncapsulationUri, kdfParams);

        XMLCipher keyCipher = XMLCipher.getInstance(kwAlgorithm);
        keyCipher.init(XMLCipher.WRAP_MODE, pubKey);
        EncryptedKey encryptedKey = keyCipher.encryptKey(doc, cek, keyEncapsulationParameters, null);

        XMLCipher dataCipher = XMLCipher.getInstance(XMLCipher.AES_256_GCM);
        dataCipher.init(XMLCipher.ENCRYPT_MODE, cek);
        EncryptedData encryptedData = dataCipher.getEncryptedData();

        KeyInfo keyInfo = new KeyInfo(doc);
        keyInfo.add(encryptedKey);
        encryptedData.setKeyInfo(keyInfo);

        doc = dataCipher.doFinal(doc, root, false);

        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        javax.xml.transform.Transformer t =
                javax.xml.transform.TransformerFactory.newInstance().newTransformer();
        t.transform(new javax.xml.transform.dom.DOMSource(doc),
                    new javax.xml.transform.stream.StreamResult(bos));
        return bos.toByteArray();
    }


    /**
     * Malformed key-transport metadata in the EncryptedKey must be rejected as
     * {@link XMLEncryptionException}, the decrypt API's declared failure type, rather than
     * escaping as a NumberFormatException (non-numeric or empty {@code ghc:KeyLen}) or an
     * IllegalArgumentException (malformed base64 in the HKDF {@code Salt} or {@code Info}).
     * All of these values are parsed from the untrusted message before any private-key operation.
     */
    @ParameterizedTest
    @CsvSource({
        EncryptionConstants.EncryptionSpecGHCNS + ",KeyLen,notanumber",
        EncryptionConstants.EncryptionSpecGHCNS + ",KeyLen,''",
        XMLDSIG_MORE_NS + ",Salt,!!!not-base64!!!",
        XMLDSIG_MORE_NS + ",Info,@@@@"
    })
    void testMLKEMMalformedKeyTransportMetadataRejected(String namespace, String localName, String badText)
            throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        KeyPair kp = keyPairs.get("ML-KEM-768");
        Document encDoc = parse(encryptToRecipientWithHkdfSaltAndInfo(kp.getPublic()));
        Element target = (Element) encDoc.getElementsByTagNameNS(namespace, localName).item(0);
        assertNotNull(target, "expected a <" + localName + "> element to mutate");
        replaceTextContent(encDoc, target, badText);

        assertThrows(XMLEncryptionException.class, () -> decryptDocument(encDoc, kp.getPrivate()));
    }

    /**
     * A childless {@code <ghc:KeyLen/>} has no text node at all; reading it must not surface as
     * a NullPointerException from the decrypt path.
     */
    @Test
    void testMLKEMChildlessKeyLenRejected() throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        KeyPair kp = keyPairs.get("ML-KEM-768");
        Document encDoc = parse(encryptToRecipient(kp.getPublic(), EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768));
        Element keyLen = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecGHCNS, "KeyLen").item(0);
        assertNotNull(keyLen, "expected a <KeyLen> element to mutate");
        while (keyLen.hasChildNodes()) {
            keyLen.removeChild(keyLen.getFirstChild());
        }

        assertThrows(XMLEncryptionException.class, () -> decryptDocument(encDoc, kp.getPrivate()));
    }

    /**
     * {@code ghc:KeyLen} comes from the message, so it must not choose the size of the derived key:
     * that comes from DataEncapsulationMethod (AES-256 KeyWrap here, 32 bytes), and a KeyLen that does
     * not match it, including one far too large to allocate, is rejected before any key derivation.
     */
    @ParameterizedTest
    @CsvSource({"200000000", "268435456", "16", "0", "-1"})
    void testMLKEMKeyLenMustMatchDataEncapsulation(String keyLen) throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        KeyPair kp = keyPairs.get("ML-KEM-768");
        Document encDoc = parse(encryptToRecipient(kp.getPublic(), EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768));
        Element keyLenElem = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecGHCNS, "KeyLen").item(0);
        assertNotNull(keyLenElem, "expected a <KeyLen> element to mutate");
        replaceTextContent(encDoc, keyLenElem, keyLen);

        XMLEncryptionException e =
            assertThrows(XMLEncryptionException.class, () -> decryptDocument(encDoc, kp.getPrivate()));
        assertTrue(e.getMessage().contains("KeyLen"), e.getMessage());
    }

    /**
     * For a Generic Hybrid Cipher EncryptedKey, an XMLCipher initialised with an algorithm checks it
     * against the nested DataEncapsulationMethod (the top-level algorithm is always generic-hybrid).
     */
    @Test
    void testMLKEMDecryptKeyChecksDataEncapsulationAlgorithm() throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        KeyPair kp = keyPairs.get("ML-KEM-768");
        Document encDoc = parse(encryptToRecipient(kp.getPublic(), EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768));
        Element encDataElem = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptedData").item(0);
        XMLCipher decryptCipher = XMLCipher.getInstance();
        decryptCipher.init(XMLCipher.DECRYPT_MODE, null);
        EncryptedData encData = decryptCipher.loadEncryptedData(encDoc, encDataElem);
        EncryptedKey ek = encData.getKeyInfo().itemEncryptedKey(0);
        String dataAlgorithm = encData.getEncryptionMethod().getAlgorithm();

        XMLCipher wrongCipher = XMLCipher.getInstance(EncryptionConstants.ALGO_ID_KEYWRAP_AES128);
        wrongCipher.init(XMLCipher.UNWRAP_MODE, kp.getPrivate());
        XMLEncryptionException e =
            assertThrows(XMLEncryptionException.class, () -> wrongCipher.decryptKey(ek, dataAlgorithm));
        assertTrue(e.getMessage().contains("does not match"), e.getMessage());

        XMLCipher rightCipher = XMLCipher.getInstance(EncryptionConstants.ALGO_ID_KEYWRAP_AES256);
        rightCipher.init(XMLCipher.UNWRAP_MODE, kp.getPrivate());
        assertNotNull(rightCipher.decryptKey(ek, dataAlgorithm));
    }

    /**
     * The generic-hybrid URI is only a key transport algorithm: an EncryptedData that claims it is
     * not exempt from the check against the algorithm the XMLCipher was initialised with.
     */
    @Test
    void testGenericHybridEncryptedDataAlgorithmRejected() throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        KeyPair kp = keyPairs.get("ML-KEM-768");
        Document encDoc = parse(encryptToRecipient(kp.getPublic(), EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768));
        Element encDataElem = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptedData").item(0);
        Element encMethodElem = (Element) encDataElem.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptionMethod").item(0);
        encMethodElem.setAttributeNS(null, "Algorithm", EncryptionConstants.ALGO_ID_KEYTRANSPORT_GENERIC_HYBRID);

        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        XMLCipher decryptCipher = XMLCipher.getInstance(XMLCipher.AES_256_GCM);
        decryptCipher.init(XMLCipher.DECRYPT_MODE, kg.generateKey());
        XMLEncryptionException e =
            assertThrows(XMLEncryptionException.class, () -> decryptCipher.doFinal(encDoc, encDataElem));
        assertTrue(e.getMessage().contains("does not match"), e.getMessage());
    }

    /**
     * A Generic Hybrid Cipher EncryptedKey without a DataEncapsulationMethod is rejected with a clear
     * error, rather than a NullPointerException message.
     */
    @Test
    void testMLKEMMissingDataEncapsulationMethodRejected() throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        KeyPair kp = keyPairs.get("ML-KEM-768");
        Document encDoc = parse(encryptToRecipient(kp.getPublic(), EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768));
        Element dem = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecGHCNS, "DataEncapsulationMethod").item(0);
        assertNotNull(dem, "expected a <DataEncapsulationMethod> element to remove");
        dem.getParentNode().removeChild(dem);

        XMLEncryptionException e =
            assertThrows(XMLEncryptionException.class, () -> decryptDocument(encDoc, kp.getPrivate()));
        assertTrue(e.getMessage().contains("Unsupported KeyWrap Algorithm"), e.getMessage());
    }

    /**
     * A Generic Hybrid Cipher EncryptedKey needs the recipient's KEM private key: any other key is
     * rejected, rather than used to unwrap the KEM ciphertext as if it were plain AES-KeyWrap.
     */
    @Test
    void testMLKEMEncryptedKeyRequiresPrivateKey() throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        KeyPair kp = keyPairs.get("ML-KEM-768");
        Document encDoc = parse(encryptToRecipient(kp.getPublic(), EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768));
        Element encDataElem = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptedData").item(0);
        XMLCipher decryptCipher = XMLCipher.getInstance();
        decryptCipher.init(XMLCipher.DECRYPT_MODE, null);
        EncryptedData encData = decryptCipher.loadEncryptedData(encDoc, encDataElem);
        EncryptedKey ek = encData.getKeyInfo().itemEncryptedKey(0);

        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        XMLCipher unwrapCipher = XMLCipher.getInstance();
        unwrapCipher.init(XMLCipher.UNWRAP_MODE, kg.generateKey());
        XMLEncryptionException e = assertThrows(XMLEncryptionException.class,
            () -> unwrapCipher.decryptKey(ek, encData.getEncryptionMethod().getAlgorithm()));
        assertTrue(e.getMessage().contains("java.security.PrivateKey"), e.getMessage());
    }

    /**
     * When encrypting, the key derivation must produce a key of the size of the AES-KeyWrap algorithm
     * the XMLCipher was initialised with: a recipient derives the key-wrap key at that size, so a
     * different size would only produce a message nobody can decrypt.
     */
    @ParameterizedTest
    @CsvSource({"128", "192", "512"})
    void testMLKEMEncryptKeyDerivationLengthMustMatchKeyWrap(int keyBitLength) throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        HKDFParams kdfParams = HKDFParams.createBuilder(keyBitLength, XMLSignature.ALGO_ID_MAC_HMAC_SHA256).build();

        XMLCipher keyCipher = XMLCipher.getInstance(EncryptionConstants.ALGO_ID_KEYWRAP_AES256);
        keyCipher.init(XMLCipher.WRAP_MODE, keyPairs.get("ML-KEM-768").getPublic());
        XMLEncryptionException e = assertThrows(XMLEncryptionException.class,
            () -> keyCipher.encryptKey(doc, kg.generateKey(),
                new KeyEncapsulationParameters(EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768, kdfParams), null));
        assertTrue(e.getMessage().contains("does not match"), e.getMessage());
    }

    /**
     * When encrypting, the key-wrap algorithm the XMLCipher was initialised with (written as
     * DataEncapsulationMethod) must be an AES-KeyWrap algorithm, which is all a recipient accepts.
     */
    @Test
    void testMLKEMEncryptRequiresAesKeyWrap() throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        HKDFParams kdfParams = HKDFParams.createBuilder(192, XMLSignature.ALGO_ID_MAC_HMAC_SHA256).build();

        XMLCipher keyCipher = XMLCipher.getInstance(XMLCipher.TRIPLEDES_KeyWrap);
        keyCipher.init(XMLCipher.WRAP_MODE, keyPairs.get("ML-KEM-768").getPublic());
        XMLEncryptionException e = assertThrows(XMLEncryptionException.class,
            () -> keyCipher.encryptKey(doc, kg.generateKey(),
                new KeyEncapsulationParameters(EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768, kdfParams), null));
        assertTrue(e.getMessage().contains("Unsupported KeyWrap Algorithm"), e.getMessage());
    }

    /**
     * ML-KEM is only a Key Encapsulation Method inside a Generic Hybrid Cipher: an XMLCipher cannot be
     * initialised with it as a key transport algorithm.
     */
    @ParameterizedTest
    @CsvSource({
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_512,
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768,
        EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_1024
    })
    void testMLKEMTopLevelTransformationRejected(String keyEncapsulationUri) throws Exception {
        XMLEncryptionException e =
            assertThrows(XMLEncryptionException.class, () -> XMLCipher.getInstance(keyEncapsulationUri));
        assertTrue(e.getMessage().contains("GenericHybridCipherMethod"), e.getMessage());
    }

    /**
     * An EncryptedKey that names ML-KEM as its top-level EncryptionMethod algorithm is rejected, rather
     * than handed to whatever JCE Cipher the provider registers under the ML-KEM name.
     */
    @Test
    void testMLKEMTopLevelEncryptedKeyAlgorithmRejected() throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        KeyPair kp = keyPairs.get("ML-KEM-768");
        Document encDoc = parse(encryptToRecipient(kp.getPublic(), EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768));
        Element encryptedKey = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptedKey").item(0);
        Element encMethod = (Element) encryptedKey.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptionMethod").item(0);
        encMethod.setAttributeNS(null, "Algorithm", EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768);

        XMLEncryptionException e =
            assertThrows(XMLEncryptionException.class, () -> decryptDocument(encDoc, kp.getPrivate()));
        assertTrue(e.getMessage().contains("GenericHybridCipherMethod"), e.getMessage());
    }

    /**
     * An EncryptedKey can be martialled more than once, for example when it is added to the KeyInfo of
     * two EncryptedData elements: each element must keep its own KeyDerivationMethod, rather than a
     * later martial moving it out of an earlier one, which could then no longer be decrypted.
     */
    @Test
    void testMLKEMEncryptedKeyMartialledTwice() throws Exception {
        Assumptions.assumeTrue(mlKemAvailable, "ML-KEM requires Java version supporting JEP 496");

        KeyPair kp = keyPairs.get("ML-KEM-768");
        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey cek = kg.generateKey();
        HKDFParams kdfParams = HKDFParams.createBuilder(256, XMLSignature.ALGO_ID_MAC_HMAC_SHA256).build();

        XMLCipher keyCipher = XMLCipher.getInstance(EncryptionConstants.ALGO_ID_KEYWRAP_AES256);
        keyCipher.init(XMLCipher.WRAP_MODE, kp.getPublic());
        EncryptedKey encryptedKey = keyCipher.encryptKey(doc, cek,
            new KeyEncapsulationParameters(EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768, kdfParams), null);
        Element first = keyCipher.martial(doc, encryptedKey);
        Element second = keyCipher.martial(doc, encryptedKey);

        for (Element element : new Element[] {first, second}) {
            assertEquals(1, element.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpec11NS, "KeyDerivationMethod").getLength());
            XMLCipher unwrapCipher = XMLCipher.getInstance(EncryptionConstants.ALGO_ID_KEYWRAP_AES256);
            unwrapCipher.init(XMLCipher.UNWRAP_MODE, kp.getPrivate());
            Key key = unwrapCipher.decryptKey(unwrapCipher.loadEncryptedKey(doc, element),
                XMLCipher.AES_256_GCM);
            assertArrayEquals(cek.getEncoded(), key.getEncoded());
        }
    }

    /** Encrypts with an HKDF that carries explicit Salt and Info elements, so they exist to mutate. */
    private byte[] encryptToRecipientWithHkdfSaltAndInfo(PublicKey pubKey) throws Exception {
        int wrapKeyBitLength = KeyUtils.getAESKeyBitSizeForWrapAlgorithm(EncryptionConstants.ALGO_ID_KEYWRAP_AES256);
        HKDFParams kdfParams = HKDFParams.createBuilder(wrapKeyBitLength, XMLSignature.ALGO_ID_MAC_HMAC_SHA256)
                .salt(new byte[]{1, 2, 3, 4, 5, 6, 7, 8})
                .info(new byte[]{9, 10, 11, 12})
                .build();
        return encryptToRecipient(pubKey, EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768, kdfParams);
    }

    private Document parse(byte[] xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(xml));
    }

    /** The full decrypt path: load the EncryptedData, unwrap the CEK with the ML-KEM private key, decrypt. */
    private void decryptDocument(Document encDoc, PrivateKey privKey) throws Exception {
        Element encDataElem = (Element) encDoc.getElementsByTagNameNS(
                EncryptionConstants.EncryptionSpecNS, "EncryptedData").item(0);
        XMLCipher decryptCipher = XMLCipher.getInstance();
        decryptCipher.init(XMLCipher.DECRYPT_MODE, null);
        EncryptedData encData = decryptCipher.loadEncryptedData(encDoc, encDataElem);
        EncryptedKey ek = encData.getKeyInfo().itemEncryptedKey(0);
        XMLCipher unwrapCipher = XMLCipher.getInstance();
        unwrapCipher.init(XMLCipher.UNWRAP_MODE, privKey);
        Key cek = unwrapCipher.decryptKey(ek, encData.getEncryptionMethod().getAlgorithm());
        decryptCipher.init(XMLCipher.DECRYPT_MODE, cek);
        decryptCipher.doFinal(encDoc, encDataElem);
    }

    private void replaceTextContent(Document doc, Element element, String newText) {
        NodeList children = element.getChildNodes();
        for (int i = children.getLength() - 1; i >= 0; i--) {
            element.removeChild(children.item(i));
        }
        Text textNode = doc.createTextNode(newText);
        element.appendChild(textNode);
    }
}
