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
package org.apache.xml.security.test.dom.algorithms;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.xml.security.algorithms.JCEMapper;
import org.apache.xml.security.algorithms.MessageDigestAlgorithm;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

public class JCEMapperTest {

    static {
        org.apache.xml.security.Init.init();
    }

    @Test
    public void testSHA1() throws Exception {
        assertEquals("MessageDigest", JCEMapper.getAlgorithmClassFromURI(MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1));
        assertEquals("SHA-1", JCEMapper.translateURItoJCEID(MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1));
    }

    @Test
    void testConfiguredAlgorithmWithoutProvider() throws Exception {
        // As in a configuration file read by Init: no JCEProvider attribute means no provider
        String uri = "urn:test:jcemapper:no-provider";
        JCEMapper.register(uri, new JCEMapper.Algorithm(algorithmElement("")));
        assertEquals("AES/CBC/ISO10126Padding", JCEMapper.translateURItoJCEID(uri));
        assertNull(JCEMapper.getJCEProviderFromURI(uri));
    }

    @Test
    void testConfiguredAlgorithmWithProvider() throws Exception {
        String uri = "urn:test:jcemapper:provider";
        JCEMapper.register(uri, new JCEMapper.Algorithm(algorithmElement(" JCEProvider=\"SunJCE\"")));
        assertEquals("SunJCE", JCEMapper.getJCEProviderFromURI(uri));
    }

    private static Element algorithmElement(String extraAttributes) throws Exception {
        String xml = "<Algorithm RequiredKey=\"AES\" JCEName=\"AES/CBC/ISO10126Padding\""
            + " AlgorithmClass=\"BlockEncryption\"" + extraAttributes + "/>";
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        return dbf.newDocumentBuilder()
            .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8))).getDocumentElement();
    }
}