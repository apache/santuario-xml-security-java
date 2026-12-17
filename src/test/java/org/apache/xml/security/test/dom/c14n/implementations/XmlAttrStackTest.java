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
package org.apache.xml.security.test.dom.c14n.implementations;

import java.time.Duration;

import org.apache.xml.security.c14n.implementations.XmlAttrStack;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

/**
 * Tests for joining xml:base values in Canonical XML 1.1.
 */
class XmlAttrStackTest {

    @ParameterizedTest
    @CsvSource({
        "http://example.org/a/b/c, d/e, http://example.org/a/b/d/e",
        "http://example.org/a/b/c, ../d, http://example.org/a/d",
        "http://example.org/a/b/c, ./d/./e/., http://example.org/a/b/d/e/",
        "http://example.org/a/b/c, ../../../../d, http://example.org/d",
        "http://example.org/a/b/, x/../y/.., http://example.org/a/b/",
        "http://example.org/a//b/, c//d, http://example.org/a/b/c/d",
        "a/b/, ../../../c, ../c",
        "a/b/, .., a/",
        "../a/, ../b, ../b",
        "http://example.org/a/, /x/./y/../z, http://example.org/x/z",
        "http://example.org/a/, //other.org/p/../q, http://other.org/q",
        "http://example.org/a?q, '', http://example.org/a?q",
        "http://example.org/a/, http://example.org/b/../c, http://example.org/c",
    })
    void testJoinURI(String baseURI, String relativeURI, String expected) throws Exception {
        assertEquals(expected, XmlAttrStack.joinURI(baseURI, relativeURI));
    }

    /**
     * Removing dot segments takes time linear in the length of the path: a long xml:base value
     * in untrusted XML must not make canonicalization take quadratic time.
     */
    @ParameterizedTest
    @ValueSource(strings = {"a/", "a/../", "../"})
    void testJoinURIWithLongPath(String segment) throws Exception {
        String prefix = "http://example.org/";
        String path = segment.repeat(1_000_000 / segment.length());
        String expected = "a/".equals(segment) ? prefix + path + "z/" : prefix + "z/";
        assertEquals(expected, assertTimeoutPreemptively(Duration.ofSeconds(10),
            () -> XmlAttrStack.joinURI(prefix + path, "z/")));
    }
}
