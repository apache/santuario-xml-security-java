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
package org.apache.xml.security.test.dom;

import java.io.InputStream;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import org.apache.xml.security.Init;
import org.apache.xml.security.algorithms.JCEMapper;
import org.apache.xml.security.algorithms.SignatureAlgorithm;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.utils.ClassLoaderUtils;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks that the bundled config.xml, used when the library is initialized from a configuration
 * file (the org.apache.xml.security.resource.config property), registers the same signature
 * algorithms and JCE algorithm mappings as the default initialization, so that an algorithm is
 * not available by default and missing when initializing from the file, or the other way round.
 */
class ConfigFileDefaultsTest {

    private static final String CONFIG_FILE = "org/apache/xml/security/resource/config.xml";

    private static Element signatureAlgorithms;
    private static Element jceAlgorithmMappings;

    @BeforeAll
    static void setup() throws Exception {
        Document doc;
        try (InputStream is = ClassLoaderUtils.getResourceAsStream(CONFIG_FILE, ConfigFileDefaultsTest.class)) {
            doc = XMLUtils.read(is, true);
        }
        Element config = doc.getDocumentElement();
        signatureAlgorithms = XMLUtils.selectNode(config.getFirstChild(), Init.CONF_NS, "SignatureAlgorithms", 0);
        Element mappings = XMLUtils.selectNode(config.getFirstChild(), Init.CONF_NS, "JCEAlgorithmMappings", 0);
        jceAlgorithmMappings = XMLUtils.selectNode(mappings.getFirstChild(), Init.CONF_NS, "Algorithms", 0);

        // The default registrations, as Init registers them without a configuration file
        JCEMapper.registerDefaultAlgorithms();
        SignatureAlgorithm.registerDefaultAlgorithms();
    }

    @Test
    void testSignatureAlgorithmsMatchDefaults() throws Exception {
        Map<String, String> fromFile = new TreeMap<>();
        for (Element element : XMLUtils.selectNodes(signatureAlgorithms.getFirstChild(), Init.CONF_NS,
                                                    "SignatureAlgorithm")) {
            fromFile.put(element.getAttributeNS(null, "URI"), element.getAttributeNS(null, "JAVACLASS"));
        }

        Field algorithmHashField = SignatureAlgorithm.class.getDeclaredField("algorithmHash");
        algorithmHashField.setAccessible(true); //NOPMD
        Map<?, ?> defaults = (Map<?, ?>) algorithmHashField.get(null);

        List<String> problems = new ArrayList<>();
        for (Map.Entry<?, ?> entry : defaults.entrySet()) {
            String uri = (String) entry.getKey();
            String javaClass = ((Class<?>) entry.getValue()).getName();
            if (!fromFile.containsKey(uri)) {
                problems.add("missing in " + CONFIG_FILE + ": " + uri);
            } else if (!javaClass.equals(fromFile.get(uri))) {
                problems.add(uri + ": " + CONFIG_FILE + " has " + fromFile.get(uri) + ", default " + javaClass);
            }
        }
        for (String uri : fromFile.keySet()) {
            if (!defaults.containsKey(uri)) {
                problems.add("not registered by default: " + uri);
            }
        }
        assertTrue(problems.isEmpty(), String.join("\n", problems));
    }

    @Test
    void testJCEAlgorithmMappingsMatchDefaults() throws Exception {
        Map<String, Element> fromFile = new TreeMap<>();
        for (Element element : XMLUtils.selectNodes(jceAlgorithmMappings.getFirstChild(), Init.CONF_NS,
                                                    "Algorithm")) {
            fromFile.put(element.getAttributeNS(null, "URI"), element);
        }

        Field algorithmsMapField = JCEMapper.class.getDeclaredField("algorithmsMap");
        algorithmsMapField.setAccessible(true); //NOPMD
        Map<?, ?> defaults = (Map<?, ?>) algorithmsMapField.get(null);

        List<String> problems = new ArrayList<>();
        for (Object key : new TreeSet<>(defaults.keySet())) {
            String uri = (String) key;
            Element element = fromFile.get(uri);
            if (element == null) {
                problems.add("missing in " + CONFIG_FILE + ": " + uri);
                continue;
            }
            if (XMLCipher.DIFFIE_HELLMAN.equals(uri)) {
                // Known difference: config.xml names the (unimplemented) DH key agreement "DH",
                // the default registration leaves its names empty. Neither is looked up.
                continue;
            }
            // Read as JCEMapper.Algorithm(Element) does
            compare(problems, uri, "JCEName", element.getAttributeNS(null, "JCEName"),
                    JCEMapper.translateURItoJCEID(uri));
            compare(problems, uri, "AlgorithmClass", element.getAttributeNS(null, "AlgorithmClass"),
                    JCEMapper.getAlgorithmClassFromURI(uri));
            compare(problems, uri, "RequiredKey", element.getAttributeNS(null, "RequiredKey"),
                    JCEMapper.getJCEKeyAlgorithmFromURI(uri));
            compare(problems, uri, "KeyLength", intAttribute(element, "KeyLength"),
                    JCEMapper.getKeyLengthFromURI(uri));
            compare(problems, uri, "IVLength", intAttribute(element, "IVLength"),
                    JCEMapper.getIVLengthFromURI(uri));
        }
        for (String uri : fromFile.keySet()) {
            if (!defaults.containsKey(uri)) {
                problems.add("not registered by default: " + uri);
            }
        }
        assertTrue(problems.isEmpty(), String.join("\n", problems));
    }

    private static int intAttribute(Element element, String name) {
        return element.hasAttributeNS(null, name) ? Integer.parseInt(element.getAttributeNS(null, name)) : 0;
    }

    private static void compare(List<String> problems, String uri, String attribute,
                                Object fromFile, Object fromDefault) {
        // A missing attribute reads as "" from the file and may be null by default
        Object file = "".equals(fromFile) ? null : fromFile;
        Object byDefault = "".equals(fromDefault) ? null : fromDefault;
        if (file == null ? byDefault != null : !file.equals(byDefault)) {
            problems.add(uri + ": " + attribute + " is " + fromFile + " in " + CONFIG_FILE
                         + ", " + fromDefault + " by default");
        }
    }
}
