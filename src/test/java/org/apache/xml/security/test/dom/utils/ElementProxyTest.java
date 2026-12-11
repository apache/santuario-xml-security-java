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
package org.apache.xml.security.test.dom.utils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

import javax.crypto.spec.SecretKeySpec;

import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.signature.Manifest;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.test.dom.TestUtils;
import org.apache.xml.security.transforms.Transforms;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks that an ElementProxy is only built from an element with the expected namespace and local name.
 */
class ElementProxyTest {

    private static final SecretKeySpec HMAC_KEY =
        new SecretKeySpec("secret".getBytes(StandardCharsets.UTF_8), "HmacSHA256");

    static {
        org.apache.xml.security.Init.init();
    }

    @Test
    void testWrongNamespaceIsRejected() throws Exception {
        Document doc = TestUtils.newDocument();
        Element manifest = doc.createElementNS("urn:foo", "foo:Manifest");
        doc.appendChild(manifest);
        assertThrows(XMLSecurityException.class, () -> new Manifest(manifest, ""));
    }

    @Test
    void testWrongLocalNameIsRejected() throws Exception {
        Document doc = TestUtils.newDocument();
        Element keyInfo = doc.createElementNS(Constants.SignatureSpecNS, "ds:Keyinfo");
        doc.appendChild(keyInfo);
        assertThrows(XMLSecurityException.class, () -> new KeyInfo(keyInfo, ""));
    }

    @Test
    void testCorrectElementIsAccepted() throws Exception {
        Document doc = TestUtils.newDocument();
        Element keyInfo = doc.createElementNS(Constants.SignatureSpecNS, "ds:KeyInfo");
        doc.appendChild(keyInfo);
        assertSame(keyInfo, new KeyInfo(keyInfo, "").getElement());
    }

    /**
     * Only a ds:Manifest in a ds:Object is unmarshalled as a Manifest: an application element that is
     * also called "Manifest" is left alone, so the signature still loads and its Id is not registered.
     */
    @Test
    void testOnlySignatureSpaceManifestInObjectIsUnmarshalled() throws Exception {
        Document doc = TestUtils.newDocument();
        Element root = doc.createElementNS("urn:app", "app:Root");
        root.setAttributeNS(Constants.NamespaceSpecNS, "xmlns:app", "urn:app");
        doc.appendChild(root);

        XMLSignature sig = new XMLSignature(doc, "", XMLSignature.ALGO_ID_MAC_HMAC_SHA256);
        root.appendChild(sig.getElement());
        Transforms transforms = new Transforms(doc);
        transforms.addTransform(Transforms.TRANSFORM_ENVELOPED_SIGNATURE);
        transforms.addTransform(Transforms.TRANSFORM_C14N_EXCL_OMIT_COMMENTS);
        sig.addDocument("", transforms, Constants.ALGO_ID_DIGEST_SHA1);
        sig.sign(HMAC_KEY);

        Element object = doc.createElementNS(Constants.SignatureSpecNS, "ds:Object");
        Element foreign = doc.createElementNS("urn:app", "app:Manifest");
        foreign.setAttributeNS(null, "Id", "foreign");
        object.appendChild(foreign);
        Manifest realManifest = new Manifest(doc);
        realManifest.addDocument("", "#foreign", null, Constants.ALGO_ID_DIGEST_SHA1, null, null);
        Element manifest = realManifest.getElement();
        manifest.setAttributeNS(null, "Id", "real");
        object.appendChild(manifest);
        sig.getElement().appendChild(object);

        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        XMLUtils.outputDOM(doc, bos);
        Document doc2 = XMLUtils.read(new ByteArrayInputStream(bos.toByteArray()), false);
        Element sigElement = (Element) doc2.getElementsByTagNameNS(
            Constants.SignatureSpecNS, Constants._TAG_SIGNATURE).item(0);

        XMLSignature signature = new XMLSignature(sigElement, "", true);
        assertNull(doc2.getElementById("foreign"));
        Element real = doc2.getElementById("real");
        assertEquals(Constants._TAG_MANIFEST, real.getLocalName());
        assertTrue(signature.checkSignatureValue(HMAC_KEY));
    }
}
