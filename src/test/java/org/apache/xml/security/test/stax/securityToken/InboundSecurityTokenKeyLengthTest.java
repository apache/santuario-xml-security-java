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
package org.apache.xml.security.test.stax.securityToken;

import java.io.ByteArrayOutputStream;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;

import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.config.Init;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.impl.InboundSecurityContextImpl;
import org.apache.xml.security.stax.impl.securityToken.AbstractInboundSecurityToken;
import org.apache.xml.security.stax.securityEvent.AlgorithmSuiteSecurityEvent;
import org.apache.xml.security.stax.securityEvent.SecurityEvent;
import org.apache.xml.security.stax.securityToken.SecurityTokenConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests the key length that the AlgorithmSuiteSecurityEvent reports for keys whose algorithm name is
 * just the family, e.g. "ML-DSA", and that have no getParams() method, as with an ML-DSA provider
 * backported to a JDK before 22: the parameter set is taken from the algorithm OID of the encoding.
 */
class InboundSecurityTokenKeyLengthTest {

    private static final String ALGORITHM = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65";

    @BeforeAll
    static void setUp() throws Exception {
        Init.init(null, InboundSecurityTokenKeyLengthTest.class);
    }

    @ParameterizedTest
    @CsvSource({
        "ML-DSA,2.16.840.1.101.3.4.3.17,44",
        "ML-DSA,2.16.840.1.101.3.4.3.18,65",
        "ML-DSA,2.16.840.1.101.3.4.3.19,87",
        "EdDSA,1.3.101.112,255",
        "EdDSA,1.3.101.113,448"
    })
    void testPublicKeyLengthFromEncoding(String family, String oid, int keyLength) throws Exception {
        List<SecurityEvent> events = new ArrayList<>();
        KeyToken token = new KeyToken(events, new FamilyOnlyPublicKey(family, subjectPublicKeyInfo(oid)));
        token.getPublicKey(ALGORITHM, XMLSecurityConstants.Asym_Sig, "id");
        assertEquals(keyLength, keyLength(events));
    }

    @ParameterizedTest
    @CsvSource({
        "2.16.840.1.101.3.4.4.1,512",
        "2.16.840.1.101.3.4.4.2,768",
        "2.16.840.1.101.3.4.4.3,1024"
    })
    void testMLKEMPrivateKeyLengthFromEncoding(String oid, int keyLength) throws Exception {
        List<SecurityEvent> events = new ArrayList<>();
        KeyToken token = new KeyToken(events, new FamilyOnlyPrivateKey("ML-KEM", privateKeyInfo(oid)));
        token.getSecretKey(ALGORITHM, XMLSecurityConstants.Asym_Key_Wrap, "id");
        assertEquals(keyLength, keyLength(events));
    }

    @Test
    void testUnknownOIDRejected() throws Exception {
        // an RSA OID under the ML-DSA name
        KeyToken token = new KeyToken(new ArrayList<>(),
            new FamilyOnlyPublicKey("ML-DSA", subjectPublicKeyInfo("1.2.840.113549.1.1.1")));
        XMLSecurityException e = assertThrows(XMLSecurityException.class,
            () -> token.getPublicKey(ALGORITHM, XMLSecurityConstants.Asym_Sig, "id"));
        assertEquals("java.security.UnknownKeyType", e.getMsgID());
    }

    private static int keyLength(List<SecurityEvent> events) {
        assertEquals(1, events.size());
        return ((AlgorithmSuiteSecurityEvent) events.get(0)).getKeyLength();
    }

    /**
     * SEQUENCE { SEQUENCE { OID }, BIT STRING }
     */
    private static byte[] subjectPublicKeyInfo(String oid) {
        return der(0x30, concat(der(0x30, der(0x06, encodeOID(oid))), der(0x03, new byte[] {0, 1, 2, 3})));
    }

    /**
     * SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING }
     */
    private static byte[] privateKeyInfo(String oid) {
        return der(0x30, concat(der(0x02, new byte[] {0}),
            concat(der(0x30, der(0x06, encodeOID(oid))), der(0x04, new byte[] {1, 2, 3}))));
    }

    private static byte[] encodeOID(String oid) {
        String[] arcs = oid.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(Integer.parseInt(arcs[0]) * 40 + Integer.parseInt(arcs[1]));
        for (int i = 2; i < arcs.length; i++) {
            long arc = Long.parseLong(arcs[i]);
            int shift = 63 - Long.numberOfLeadingZeros(arc | 1);
            for (int s = shift / 7 * 7; s > 0; s -= 7) {
                out.write((int) ((arc >> s) & 0x7F) | 0x80);
            }
            out.write((int) (arc & 0x7F));
        }
        return out.toByteArray();
    }

    private static byte[] der(int tag, byte[] content) {
        // short form lengths only: enough for these tests
        return concat(new byte[] {(byte) tag, (byte) content.length}, content);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    private static class FamilyOnlyKey implements Key {
        private static final long serialVersionUID = 1L;
        private final String algorithm;
        private final String format;
        private final byte[] encoded;

        FamilyOnlyKey(String algorithm, String format, byte[] encoded) {
            this.algorithm = algorithm;
            this.format = format;
            this.encoded = encoded;
        }

        @Override
        public String getAlgorithm() {
            return algorithm;
        }

        @Override
        public String getFormat() {
            return format;
        }

        @Override
        public byte[] getEncoded() {
            return encoded.clone();
        }
    }

    private static final class FamilyOnlyPublicKey extends FamilyOnlyKey implements PublicKey {
        private static final long serialVersionUID = 1L;

        FamilyOnlyPublicKey(String algorithm, byte[] encoded) {
            super(algorithm, "X.509", encoded);
        }
    }

    private static final class FamilyOnlyPrivateKey extends FamilyOnlyKey implements PrivateKey {
        private static final long serialVersionUID = 1L;

        FamilyOnlyPrivateKey(String algorithm, byte[] encoded) {
            super(algorithm, "PKCS#8", encoded);
        }
    }

    private static final class KeyToken extends AbstractInboundSecurityToken {

        private final Key key;

        KeyToken(List<SecurityEvent> events, Key key) {
            super(newContext(events), "token", SecurityTokenConstants.KeyIdentifier_KeyValue, false);
            this.key = key;
        }

        private static InboundSecurityContextImpl newContext(List<SecurityEvent> events) {
            InboundSecurityContextImpl context = new InboundSecurityContextImpl();
            context.addSecurityEventListener(events::add);
            return context;
        }

        @Override
        protected Key getKey(String algorithmURI, XMLSecurityConstants.AlgorithmUsage algorithmUsage,
                             String correlationID) {
            return key;
        }

        @Override
        protected PublicKey getPubKey(String algorithmURI, XMLSecurityConstants.AlgorithmUsage algorithmUsage,
                                      String correlationID) {
            return (PublicKey) key;
        }

        @Override
        public SecurityTokenConstants.TokenType getTokenType() {
            return SecurityTokenConstants.KeyValueToken;
        }
    }
}
