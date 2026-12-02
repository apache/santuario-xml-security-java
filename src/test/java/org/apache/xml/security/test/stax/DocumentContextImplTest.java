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
package org.apache.xml.security.test.stax;

import java.util.Arrays;

import org.apache.xml.security.stax.impl.DocumentContextImpl;
import org.junit.jupiter.api.Test;

import static org.apache.xml.security.stax.ext.XMLSecurityConstants.ContentType.ENCRYPTION;
import static org.apache.xml.security.stax.ext.XMLSecurityConstants.ContentType.SIGNATURE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the tracking of the signed and encrypted regions in DocumentContextImpl.
 */
class DocumentContextImplTest {

    /**
     * Regions opened with the same processor index must not overwrite each other.
     */
    @Test
    void testNestedRegionsWithSameIndex() {
        DocumentContextImpl documentContext = new DocumentContextImpl();
        Object signature = new Object();
        Object encryption = new Object();

        documentContext.setIsInSignedContent(3, signature);
        documentContext.setIsInEncryptedContent(3, encryption);
        assertTrue(documentContext.isInSignedContent());
        assertTrue(documentContext.isInEncryptedContent());
        assertEquals(Arrays.asList(SIGNATURE, ENCRYPTION), documentContext.getProtectionOrder());

        //closing the inner region keeps the outer one
        documentContext.unsetIsInEncryptedContent(encryption);
        assertTrue(documentContext.isInSignedContent());
        assertFalse(documentContext.isInEncryptedContent());
        assertEquals(Arrays.asList(SIGNATURE), documentContext.getProtectionOrder());

        documentContext.unsetIsInSignedContent(signature);
        assertFalse(documentContext.isInSignedContent());
        assertTrue(documentContext.getProtectionOrder().isEmpty());
    }

    @Test
    void testTwoSignedRegionsWithSameIndex() {
        DocumentContextImpl documentContext = new DocumentContextImpl();
        Object outer = new Object();
        Object inner = new Object();

        documentContext.setIsInSignedContent(-1, outer);
        documentContext.setIsInSignedContent(-1, inner);
        documentContext.unsetIsInSignedContent(inner);
        assertTrue(documentContext.isInSignedContent());
        documentContext.unsetIsInSignedContent(outer);
        assertFalse(documentContext.isInSignedContent());
    }

    /**
     * Registering the same key again, with another index, must not leave the first region behind.
     */
    @Test
    void testSameKeyRegisteredTwice() {
        DocumentContextImpl documentContext = new DocumentContextImpl();
        Object key = new Object();

        documentContext.setIsInSignedContent(-1, key);
        documentContext.setIsInSignedContent(4, key);
        documentContext.unsetIsInSignedContent(key);
        assertFalse(documentContext.isInSignedContent());
        assertTrue(documentContext.getProtectionOrder().isEmpty());
    }

    @Test
    void testProtectionOrderFollowsIndex() {
        DocumentContextImpl documentContext = new DocumentContextImpl();
        documentContext.setIsInEncryptedContent(5, new Object());
        documentContext.setIsInSignedContent(2, new Object());
        assertEquals(Arrays.asList(SIGNATURE, ENCRYPTION), documentContext.getProtectionOrder());
    }

    /**
     * A clone (as used by sub chains) works on the same regions as the original.
     */
    @Test
    void testCloneSharesRegions() throws Exception {
        DocumentContextImpl documentContext = new DocumentContextImpl();
        documentContext.setEncoding("UTF-8");
        DocumentContextImpl clone = documentContext.clone();
        assertEquals("UTF-8", clone.getEncoding());

        Object key = new Object();
        clone.setIsInEncryptedContent(1, key);
        assertTrue(documentContext.isInEncryptedContent());
        documentContext.unsetIsInEncryptedContent(key);
        assertFalse(clone.isInEncryptedContent());
    }
}
