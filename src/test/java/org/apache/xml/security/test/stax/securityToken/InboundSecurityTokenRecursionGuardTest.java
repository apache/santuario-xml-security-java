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

import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.PublicKey;

import javax.crypto.spec.SecretKeySpec;

import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.impl.securityToken.AbstractInboundSecurityToken;
import org.apache.xml.security.stax.securityToken.SecurityTokenConstants;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests that the guard against recursive key references is reset when getting the key fails,
 * so that the token can still be used afterwards, and that a real recursive reference is still
 * rejected.
 */
class InboundSecurityTokenRecursionGuardTest {

    private static final String ALGORITHM = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";

    @BeforeAll
    static void setUp() {
        org.apache.xml.security.Init.init();
    }

    @Test
    void testSecretKeyAfterFailure() throws Exception {
        FailingOnceToken token = new FailingOnceToken();
        assertThrows(XMLSecurityException.class, () -> getSecretKey(token));
        assertEquals(token.key, getSecretKey(token));
    }

    @Test
    void testPublicKeyAfterFailure() throws Exception {
        FailingOnceToken token = new FailingOnceToken();
        assertThrows(XMLSecurityException.class, () -> getPublicKey(token));
        assertEquals(token.publicKey, getPublicKey(token));
    }

    @Test
    void testRecursiveReferenceStillRejected() throws Exception {
        FailingOnceToken token = new FailingOnceToken();
        token.fail = false;
        token.recurse = true;
        XMLSecurityException e = assertThrows(XMLSecurityException.class, () -> getSecretKey(token));
        assertEquals("stax.recursiveKeyReference", e.getMsgID());
        //the outer call was unwound by the exception, so the token is usable again
        token.recurse = false;
        assertEquals(token.key, getSecretKey(token));
    }

    private static Key getSecretKey(FailingOnceToken token) throws XMLSecurityException {
        return token.getSecretKey(ALGORITHM, XMLSecurityConstants.Enc, "id");
    }

    private static PublicKey getPublicKey(FailingOnceToken token) throws XMLSecurityException {
        return token.getPublicKey(ALGORITHM, XMLSecurityConstants.Asym_Sig, "id");
    }

    private static final class FailingOnceToken extends AbstractInboundSecurityToken {

        final Key key = new SecretKeySpec(new byte[16], "AES");
        final PublicKey publicKey;
        boolean fail = true;
        boolean recurse;

        FailingOnceToken() throws Exception {
            super(null, "token", SecurityTokenConstants.KeyIdentifier_KeyValue, false);
            publicKey = KeyPairGenerator.getInstance("EC").generateKeyPair().getPublic();
        }

        @Override
        protected Key getKey(String algorithmURI, XMLSecurityConstants.AlgorithmUsage algorithmUsage,
                             String correlationID) throws XMLSecurityException {
            if (recurse) {
                return getSecretKey(algorithmURI, algorithmUsage, correlationID);
            }
            failIfRequested();
            return key;
        }

        @Override
        protected PublicKey getPubKey(String algorithmURI, XMLSecurityConstants.AlgorithmUsage algorithmUsage,
                                      String correlationID) throws XMLSecurityException {
            failIfRequested();
            return publicKey;
        }

        private void failIfRequested() throws XMLSecurityException {
            if (fail) {
                fail = false;
                throw new XMLSecurityException("stax.keyNotFound");
            }
        }

        @Override
        public SecurityTokenConstants.TokenType getTokenType() {
            return SecurityTokenConstants.KeyValueToken;
        }
    }
}
