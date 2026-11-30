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
package org.apache.xml.security.test.stax.resourceResolvers;

import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.config.Init;
import org.apache.xml.security.stax.config.ResourceResolverMapper;
import org.apache.xml.security.stax.impl.resourceResolvers.ResolverXPointer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests that the StAX xpointer resolver only accepts the two supported same-document
 * forms, #xpointer(/) and #xpointer(id('ID')), and nothing that merely contains them.
 */
class ResolverXPointerTest {

    private final ResolverXPointer resolver = new ResolverXPointer();

    @Test
    void testSupportedXPointers() {
        assertNotNull(resolver.canResolve("#xpointer(/)", null));
        assertNotNull(resolver.canResolve("#xpointer(id('a'))", null));
        assertNotNull(resolver.canResolve("#xpointer(id(\"a\"))", null));

        assertNull(new ResolverXPointer("#xpointer(/)").getId());
        assertEquals("a", new ResolverXPointer("#xpointer(id('a'))").getId());
        assertEquals("a", new ResolverXPointer("#xpointer(id(\"a\"))").getId());
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "doc.xml#xpointer(id('a'))",
        "other.xml?x=id('a'))",
        "id('a'))",
        "#xpointer(id('a'))trailing",
        "#xpointer(/foo)",
        "#xpointer(/",
        "#xpointer(/)x",
        "#xpointer(id('a\"))",
    })
    void testRejectsOtherURIs(String uri) {
        assertNull(resolver.canResolve(uri, null));
    }

    /**
     * A reference to another document must not be resolved as a same-document reference.
     */
    @Test
    void testExternalXPointerReferenceIsNotSameDocument() throws Exception {
        Init.init(this.getClass().getClassLoader().getResource("security-config.xml").toURI(), this.getClass());
        assertThrows(XMLSecurityException.class,
            () -> ResourceResolverMapper.getResourceResolver("doc.xml#xpointer(id('a'))", null));
    }
}
