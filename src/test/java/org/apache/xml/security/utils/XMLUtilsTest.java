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
package org.apache.xml.security.utils;

import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * This test checks {@link XMLUtils} class methods, responsible for Base64 values formatting in XML documents.
 */
class XMLUtilsTest {

    /**
     * {@link XMLUtils#getSet} collects a DOM subtree into a node-set when a signature
     * Reference resolves to attacker-controlled XML. It must not overflow the Java stack
     * on deeply nested input; a depth that comfortably exceeds the threshold at which the
     * former recursive implementation raised {@link StackOverflowError} is used here.
     */
    @Test
    void testGetSetHandlesDeeplyNestedInput() throws Exception {
        final int depth = 20000;
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().newDocument();
        Element root = doc.createElementNS(null, "r");
        doc.appendChild(root);
        Element cur = root;
        for (int i = 0; i < depth; i++) {
            Element child = doc.createElementNS(null, "e");
            // Adjacent text nodes exercise the text-run coalescing branch.
            cur.appendChild(doc.createTextNode("a"));
            cur.appendChild(doc.createTextNode("b"));
            cur.appendChild(child);
            cur = child;
        }
        cur.appendChild(doc.createTextNode("leaf"));

        Set<Node> result = new LinkedHashSet<>();
        XMLUtils.getSet(root, result, null, true);

        // (depth + 1) elements, plus one coalesced text node per level and the leaf text.
        assertEquals(2 * depth + 2, result.size());
    }
}
