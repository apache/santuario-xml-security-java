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
package org.apache.xml.security.test.dom.secure_val;


import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;

import javax.crypto.spec.SecretKeySpec;

import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.signature.XMLSignatureException;
import org.apache.xml.security.test.dom.TestUtils;
import org.apache.xml.security.test.dom.interop.InteropTestBase;
import org.apache.xml.security.transforms.Transforms;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import static org.apache.xml.security.test.XmlSecTestEnvironment.resolveFile;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;



/**
 * This is a test for a wrapping attack.
 */
public class WrappingAttackTest extends InteropTestBase {

    private static final SecretKeySpec HMAC_KEY =
        new SecretKeySpec("secret".getBytes(StandardCharsets.UTF_8), "HmacSHA256");

    static {
        org.apache.xml.security.Init.init();
    }

    @Test
    public void testWrappingAttack() throws Exception {
        boolean success = readAndVerifySignature("manifestSignatureWrapping.xml");
        assertTrue(success);
        try {
            readAndVerifySignatureAndSetManifest("manifestSignatureWrapping.xml");
            fail("Failure expected when secure validation is enabled");
        } catch (XMLSignatureException ex) {
            assertTrue(ex.getMessage().contains("no XMLSignatureInput"));
        }
    }

    /**
     * An unreferenced ds:Object that reuses an ID the application has already registered must not
     * take that ID over when the signature is unmarshalled with secure validation.
     */
    @Test
    void testObjectCannotTakeOverRegisteredId() throws Exception {
        Document doc = signedDocumentWithObjects("A1");
        Element assertion = (Element) doc.getElementsByTagNameNS("urn:app", "Assertion").item(0);
        assertion.setIdAttributeNS(null, "ID", true);

        XMLSignature signature = new XMLSignature(signatureElement(doc), "", true);
        assertSame(assertion, doc.getElementById("A1"));
        assertTrue(signature.checkSignatureValue(HMAC_KEY));
        assertSame(assertion, doc.getElementById("A1"));
    }

    /**
     * Duplicate IDs inside the signature still unmarshal; the first registration is kept and both
     * attributes remain ID attributes, so a Reference to the value is still caught as a duplicate.
     */
    @Test
    void testDuplicateObjectIdsKeepFirstRegistration() throws Exception {
        Document doc = signedDocumentWithObjects("o1", "o1");
        new XMLSignature(signatureElement(doc), "", true);

        NodeList objects = doc.getElementsByTagNameNS(Constants.SignatureSpecNS, Constants._TAG_OBJECT);
        Element first = (Element) objects.item(0);
        Element second = (Element) objects.item(1);
        assertSame(first, doc.getElementById("o1"));
        assertTrue(first.getAttributeNodeNS(null, "Id").isId());
        assertTrue(second.getAttributeNodeNS(null, "Id").isId());
        assertFalse(XMLUtils.protectAgainstWrappingAttack(doc.getDocumentElement(), "o1"));
    }

    @Test
    void testUniqueObjectIdIsRegistered() throws Exception {
        Document doc = signedDocumentWithObjects("o1");
        new XMLSignature(signatureElement(doc), "", true);
        Element object = (Element) doc.getElementsByTagNameNS(Constants.SignatureSpecNS, Constants._TAG_OBJECT).item(0);
        assertSame(object, doc.getElementById("o1"));
    }

    /**
     * Builds an enveloped-signed document containing an app:Assertion with ID="A1", appends a
     * ds:Object with each of the given Id values to the signature, and re-parses it.
     */
    private static Document signedDocumentWithObjects(String... objectIds) throws Exception {
        Document doc = TestUtils.newDocument();
        Element root = doc.createElementNS("urn:app", "app:Response");
        root.setAttributeNS(Constants.NamespaceSpecNS, "xmlns:app", "urn:app");
        doc.appendChild(root);
        Element assertion = doc.createElementNS("urn:app", "app:Assertion");
        assertion.setAttributeNS(null, "ID", "A1");
        root.appendChild(assertion);

        XMLSignature sig = new XMLSignature(doc, "", XMLSignature.ALGO_ID_MAC_HMAC_SHA256);
        root.appendChild(sig.getElement());
        Transforms transforms = new Transforms(doc);
        transforms.addTransform(Transforms.TRANSFORM_ENVELOPED_SIGNATURE);
        transforms.addTransform(Transforms.TRANSFORM_C14N_EXCL_OMIT_COMMENTS);
        sig.addDocument("", transforms, Constants.ALGO_ID_DIGEST_SHA1);
        sig.sign(HMAC_KEY);

        for (String id : objectIds) {
            Element object = doc.createElementNS(Constants.SignatureSpecNS, "ds:Object");
            object.setAttributeNS(null, "Id", id);
            sig.getElement().appendChild(object);
        }

        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        XMLUtils.outputDOM(doc, bos);
        return XMLUtils.read(new ByteArrayInputStream(bos.toByteArray()), false);
    }

    private static Element signatureElement(Document doc) {
        return (Element) doc.getElementsByTagNameNS(Constants.SignatureSpecNS, Constants._TAG_SIGNATURE).item(0);
    }


    private boolean readAndVerifySignature(String file) throws Exception {
        File f = resolveFile("src", "test", "resources", "at", "iaik", "ixsil", "coreFeatures", "signatures", file);
        org.w3c.dom.Document doc = XMLUtils.read(f, false);

        Element sigElement = (Element) doc.getElementsByTagNameNS(Constants.SignatureSpecNS, Constants._TAG_SIGNATURE)
            .item(0);
        XMLSignature signature = new XMLSignature(sigElement, f.toURI().toURL().toString());
        return signature.checkSignatureValue(signature.getKeyInfo().getPublicKey());
    }


    private boolean readAndVerifySignatureAndSetManifest(String file) throws Exception {
        File f = resolveFile("src", "test", "resources", "at", "iaik", "ixsil", "coreFeatures", "signatures", file);

        org.w3c.dom.Document doc = XMLUtils.read(f, false);

        Element sigElement = (Element) doc.getElementsByTagNameNS(Constants.SignatureSpecNS, Constants._TAG_SIGNATURE)
            .item(0);

        Element manifestElement = (Element) doc.getElementsByTagName("Manifest").item(0);
        manifestElement.setIdAttribute("Id", true);

        XMLSignature signature = new XMLSignature(sigElement, f.toURI().toURL().toString(), true);
        return signature.checkSignatureValue(signature.getKeyInfo().getPublicKey());
    }

}