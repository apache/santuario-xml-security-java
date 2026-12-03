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
package org.apache.xml.security.test.stax.signature;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.List;

import javax.crypto.spec.SecretKeySpec;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import org.apache.xml.security.keys.content.X509Data;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.stax.ext.InboundXMLSec;
import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.securityEvent.SecurityEventConstants;
import org.apache.xml.security.stax.securityEvent.X509TokenSecurityEvent;
import org.apache.xml.security.test.stax.utils.StAX2DOM;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * A signature verification key configured via XMLSecurityProperties.setSignatureVerificationKey
 * must be used for verification even when the document carries a ds:KeyValue.
 */
class KeyValuePinnedKeyTest extends AbstractSignatureVerificationTest {

    private final TransformerFactory transformerFactory = TransformerFactory.newInstance();

    private byte[] signWithKeyValue(KeyPair signingKeyPair) throws Exception {
        return sign(signingKeyPair, (X509Certificate[]) null);
    }

    private byte[] sign(KeyPair signingKeyPair, X509Certificate... certs) throws Exception {
        Document document = XMLUtils.readResource("ie/baltimore/merlin-examples/merlin-xmlenc-five/plaintext.xml",
            getClass().getClassLoader(), false);
        List<String> localNames = new ArrayList<>();
        localNames.add("PaymentInfo");
        XMLSignature sig = signUsingDOM(
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", document, localNames, signingKeyPair.getPrivate());
        if (certs != null && certs.length == 1) {
            sig.addKeyInfo(certs[0]);
        } else if (certs != null && certs.length > 1) {
            X509Data x509Data = new X509Data(document);
            for (X509Certificate cert : certs) {
                x509Data.addCertificate(cert);
            }
            sig.getKeyInfo().add(x509Data);
        } else {
            sig.addKeyInfo(signingKeyPair.getPublic());
        }

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        transformerFactory.newTransformer().transform(new DOMSource(document), new StreamResult(baos));
        return baos.toByteArray();
    }

    private void verify(byte[] signed, Key pinnedKey) throws Exception {
        verify(signed, pinnedKey, null);
    }

    private void verify(byte[] signed, Key pinnedKey, TestSecurityEventListener listener) throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setSignatureVerificationKey(pinnedKey);
        InboundXMLSec inboundXMLSec = XMLSec.getInboundWSSec(properties);
        XMLStreamReader xmlStreamReader = xmlInputFactory.createXMLStreamReader(new ByteArrayInputStream(signed));
        XMLStreamReader securityStreamReader = inboundXMLSec.processInMessage(xmlStreamReader, null, listener);
        StAX2DOM.readDoc(securityStreamReader);
    }

    private X509Certificate getReceiverCertificate() throws Exception {
        KeyStore receiver = KeyStore.getInstance("JKS");
        try (InputStream is = getClass().getClassLoader().getResourceAsStream("receiver.jks")) {
            receiver.load(is, "default".toCharArray());
        }
        return (X509Certificate) receiver.getCertificate("receiver");
    }

    /**
     * The attacker signs with their own key and embeds it as KeyValue: verification against the
     * pinned key must fail.
     */
    @Test
    void testAttackerKeyValueRejectedWhenKeyPinned() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair attacker = kpg.generateKeyPair();

        KeyStore keyStore = KeyStore.getInstance("jks");
        keyStore.load(
            this.getClass().getClassLoader().getResource("transmitter.jks").openStream(),
            "default".toCharArray()
        );
        PublicKey partnerKey = ((X509Certificate) keyStore.getCertificate("transmitter")).getPublicKey();

        byte[] signed = signWithKeyValue(attacker);
        assertThrows(XMLStreamException.class, () -> verify(signed, partnerKey));
    }

    /**
     * The caller pinned an HMAC key; an attacker RSA signature with KeyValue must not verify.
     */
    @Test
    void testAttackerKeyValueRejectedWhenHmacKeyPinned() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        byte[] signed = signWithKeyValue(kpg.generateKeyPair());
        Key hmacKey = new SecretKeySpec(new byte[32], "HmacSHA256");
        assertThrows(XMLStreamException.class, () -> verify(signed, hmacKey));
    }

    /**
     * The caller pinned an HMAC key; an RSA signature with an X509Data certificate must not verify.
     * (Uses the test keystore's certificate as a stand-in for an attacker's self-signed one.)
     */
    @Test
    void testX509DataRejectedWhenHmacKeyPinned() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("jks");
        keyStore.load(
            this.getClass().getClassLoader().getResource("transmitter.jks").openStream(),
            "default".toCharArray()
        );
        X509Certificate cert = (X509Certificate) keyStore.getCertificate("transmitter");
        java.security.PrivateKey priv = (java.security.PrivateKey) keyStore.getKey("transmitter",
            "default".toCharArray());
        byte[] signed = sign(new KeyPair(cert.getPublicKey(), priv), cert);
        Key hmacKey = new SecretKeySpec(new byte[32], "HmacSHA256");
        assertThrows(XMLStreamException.class, () -> verify(signed, hmacKey));
    }

    /**
     * With a pinned key, a certificate in the KeyInfo that does not contain that key must be
     * rejected, rather than reported in the security events as if it identified the signer.
     */
    @Test
    void testOtherCertificateRejectedWhenKeyPinned() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("jks");
        keyStore.load(
            this.getClass().getClassLoader().getResource("transmitter.jks").openStream(),
            "default".toCharArray()
        );
        X509Certificate signerCert = (X509Certificate) keyStore.getCertificate("transmitter");
        PrivateKey signerKey = (PrivateKey) keyStore.getKey("transmitter",
            "default".toCharArray());

        KeyStore receiver = KeyStore.getInstance("JKS");
        try (InputStream is = getClass().getClassLoader().getResourceAsStream("receiver.jks")) {
            receiver.load(is, "default".toCharArray());
        }
        X509Certificate otherCert = (X509Certificate) receiver.getCertificate("receiver");

        byte[] signed = sign(new KeyPair(signerCert.getPublicKey(), signerKey), otherCert);
        assertThrows(XMLStreamException.class, () -> verify(signed, signerCert.getPublicKey()));
    }

    /**
     * With a pinned key, a certificate in the KeyInfo that contains that key is accepted.
     */
    @Test
    void testMatchingCertificateAcceptedWhenKeyPinned() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("jks");
        keyStore.load(
            this.getClass().getClassLoader().getResource("transmitter.jks").openStream(),
            "default".toCharArray()
        );
        X509Certificate signerCert = (X509Certificate) keyStore.getCertificate("transmitter");
        PrivateKey signerKey = (PrivateKey) keyStore.getKey("transmitter",
            "default".toCharArray());

        byte[] signed = sign(new KeyPair(signerCert.getPublicKey(), signerKey), signerCert);
        verify(signed, signerCert.getPublicKey());
    }

    /**
     * With a pinned key, the certificate that contains that key need not be the first one in
     * the X509Data (for example a chain with the CA certificate first). It is the one reported.
     */
    @Test
    void testMatchingCertificateAfterOtherCertificateAcceptedWhenKeyPinned() throws Exception {
        KeyStore transmitter = KeyStore.getInstance("JKS");
        try (InputStream is = getClass().getClassLoader().getResourceAsStream("transmitter.jks")) {
            transmitter.load(is, "default".toCharArray());
        }
        X509Certificate signerCert = (X509Certificate) transmitter.getCertificate("transmitter");
        PrivateKey signerKey = (PrivateKey) transmitter.getKey("transmitter",
            "default".toCharArray());
        X509Certificate otherCert = getReceiverCertificate();

        byte[] signed = sign(new KeyPair(signerCert.getPublicKey(), signerKey), otherCert, signerCert);
        TestSecurityEventListener listener = new TestSecurityEventListener();
        verify(signed, signerCert.getPublicKey(), listener);

        X509TokenSecurityEvent tokenEvent = listener.getSecurityEvent(SecurityEventConstants.X509Token);
        assertNotNull(tokenEvent);
        X509Certificate[] reported = tokenEvent.getSecurityToken().getX509Certificates();
        assertEquals(signerCert, reported[0]);
    }

    /**
     * With a pinned key, several certificates none of which contains that key are rejected.
     */
    @Test
    void testOtherCertificatesRejectedWhenKeyPinned() throws Exception {
        KeyStore transmitter = KeyStore.getInstance("JKS");
        try (InputStream is = getClass().getClassLoader().getResourceAsStream("transmitter.jks")) {
            transmitter.load(is, "default".toCharArray());
        }
        X509Certificate signerCert = (X509Certificate) transmitter.getCertificate("transmitter");
        PrivateKey signerKey = (PrivateKey) transmitter.getKey("transmitter",
            "default".toCharArray());
        X509Certificate otherCert = getReceiverCertificate();

        byte[] signed = sign(new KeyPair(signerCert.getPublicKey(), signerKey), otherCert, otherCert);
        assertThrows(XMLStreamException.class, () -> verify(signed, signerCert.getPublicKey()));
    }

    /**
     * A pinned key is matched to the certificate by its key material, not only by its encoding,
     * which some providers (for example for keys held in a hardware token) do not offer.
     */
    @Test
    void testMatchingCertificateAcceptedWhenPinnedKeyHasNoEncoding() throws Exception {
        KeyStore transmitter = KeyStore.getInstance("JKS");
        try (InputStream is = getClass().getClassLoader().getResourceAsStream("transmitter.jks")) {
            transmitter.load(is, "default".toCharArray());
        }
        X509Certificate signerCert = (X509Certificate) transmitter.getCertificate("transmitter");
        PrivateKey signerKey = (PrivateKey) transmitter.getKey("transmitter",
            "default".toCharArray());

        byte[] signed = sign(new KeyPair(signerCert.getPublicKey(), signerKey), signerCert);
        verify(signed, new UnencodedRSAPublicKey((RSAPublicKey) signerCert.getPublicKey()));
    }

    /**
     * An RSA public key that, like some provider keys, has no encoded form.
     */
    private static final class UnencodedRSAPublicKey implements RSAPublicKey {
        private static final long serialVersionUID = 1L;
        private final BigInteger modulus;
        private final BigInteger publicExponent;

        UnencodedRSAPublicKey(RSAPublicKey key) {
            this.modulus = key.getModulus();
            this.publicExponent = key.getPublicExponent();
        }

        @Override
        public BigInteger getModulus() {
            return modulus;
        }

        @Override
        public BigInteger getPublicExponent() {
            return publicExponent;
        }

        @Override
        public String getAlgorithm() {
            return "RSA";
        }

        @Override
        public String getFormat() {
            return null;
        }

        @Override
        public byte[] getEncoded() {
            return null;
        }
    }
}
