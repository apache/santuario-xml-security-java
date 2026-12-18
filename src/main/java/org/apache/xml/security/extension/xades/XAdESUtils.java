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
package org.apache.xml.security.extension.xades;

import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.XMLUtils;
import org.w3c.dom.Attr;
import org.w3c.dom.Element;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.xml.crypto.XMLStructure;
import javax.xml.crypto.dom.DOMStructure;
import javax.xml.crypto.dsig.XMLObject;

/**
 * Helpers for XAdES signatures.
 *
 * <p>A XAdES signature has a {@code ds:Reference} to the {@code Id} of its {@code SignedProperties}. That
 * reference can only be resolved if the {@code Id} is registered as an XML ID, which an XML parser does not
 * do without a schema or DTD. Neither {@link XMLSignature} nor JSR-105 ({@code javax.xml.crypto.dsig})
 * knows XAdES, so it has to be registered explicitly:
 * <ul>
 *   <li>{@link XMLSignature}: {@link XAdESBBValidator} does it. Callers that do not use the validator, or
 *       verify the signature before they use it, call {@link #registerSignedPropertiesId(XMLSignature)};</li>
 *   <li>JSR-105, with any provider: the caller, with
 *       {@link #registerSignedPropertiesId(javax.xml.crypto.dsig.XMLSignature)}.</li>
 * </ul>
 */
public final class XAdESUtils {

    private XAdESUtils() {
    }

    /**
     * Registers the {@code Id} of XAdES {@code SignedProperties} in a signature as an XML ID.
     *
     * <p>Without this call, {@link XMLSignature#checkSignatureValue} fails for a XAdES signature with a
     * {@link org.apache.xml.security.signature.MissingResourceFailureException}, unless
     * {@link XAdESBBValidator} has registered the {@code Id} before. The call is also needed before a
     * parsed XAdES signature is signed again.
     *
     * <p>Call it after parsing and before verifying the signature:
     * <pre>{@code
     * // Register the Ids of your own signed elements first
     * contentElement.setIdAttributeNS(null, "Id", true);
     *
     * XMLSignature signature = new XMLSignature(signatureElement, "", true);
     * XAdESUtils.registerSignedPropertiesId(signature);
     * boolean valid = signature.checkSignatureValue(publicKey);
     * }</pre>
     *
     * <p>Only {@code SignedProperties} in a {@code QualifyingProperties} that is a direct child of a
     * {@code ds:Object} of this signature is registered. An {@code Id} that is already registered for
     * another element is not taken over. A signature without XAdES properties is left unchanged.
     *
     * <p>This makes the reference resolvable and checks nothing. Use {@link XAdESBBValidator} to validate
     * the XAdES properties.
     *
     * @param signature a signature parsed from a DOM document
     */
    public static void registerSignedPropertiesId(XMLSignature signature) {
        for (Element qualifyingProperties : findInObjects(signature, XAdESConstants.TAG_QUALIFYING_PROPERTIES)) {
            registerSignedPropertiesId(qualifyingProperties);
        }
    }

    /**
     * Registers the {@code Id} of XAdES {@code SignedProperties} in a JSR-105 signature as an XML ID.
     *
     * <p>JSR-105 providers do not know XAdES: neither {@code ApacheXMLDSig} of this library nor
     * {@code XMLDSig} of the JDK. Without this call they fail to validate a XAdES signature with "Cannot
     * resolve element with ID".
     *
     * <p>Call it after unmarshalling and before validating the signature:
     * <pre>{@code
     * DOMValidateContext context = new DOMValidateContext(publicKey, signatureElement);
     * // Register the Ids of your own signed elements first
     * context.setIdAttributeNS(contentElement, null, "Id");
     *
     * XMLSignature signature = factory.unmarshalXMLSignature(context);
     * XAdESUtils.registerSignedPropertiesId(signature);
     * boolean valid = signature.validate(context);
     * }</pre>
     *
     * <p>Only {@code SignedProperties} in a {@code QualifyingProperties} that is a direct child of a
     * {@code ds:Object} of this signature is registered. An {@code Id} that is already registered for
     * another element is not taken over. A signature without XAdES properties is left unchanged.
     *
     * <p>This makes the reference resolvable and checks nothing. Use {@link XAdESBBValidator} to validate
     * the XAdES properties.
     *
     * @param signature a signature unmarshalled from a DOM document
     */
    public static void registerSignedPropertiesId(javax.xml.crypto.dsig.XMLSignature signature) {
        for (XMLObject object : signature.getObjects()) {
            for (XMLStructure content : object.getContent()) {
                if (content instanceof DOMStructure && ((DOMStructure) content).getNode() instanceof Element) {
                    registerSignedPropertiesId((Element) ((DOMStructure) content).getNode());
                }
            }
        }
    }

    /** Ignores an element that is not a XAdES {@code QualifyingProperties}. */
    private static void registerSignedPropertiesId(Element objectChild) {
        if (!XAdESConstants.XADES_V132_NS.equals(objectChild.getNamespaceURI())
                || !XAdESConstants.TAG_QUALIFYING_PROPERTIES.equals(objectChild.getLocalName())) {
            return;
        }
        Element signedProperties = XMLUtils.selectNode(objectChild.getFirstChild(),
                XAdESConstants.XADES_V132_NS, XAdESConstants.TAG_SIGNED_PROPERTIES, 0);
        if (signedProperties == null) {
            return;
        }
        Attr id = signedProperties.getAttributeNodeNS(null, Constants._ATT_ID);
        if (id != null && signedProperties.getOwnerDocument().getElementById(id.getValue()) == null) {
            signedProperties.setIdAttributeNode(id, true);
        }
    }

    /**
     * Returns all XAdES v1.3.2 elements with the given name that are direct children of a
     * {@code ds:Object} that is a direct child of the signature element. Elements nested
     * deeper (e.g. inside a counter-signature or a {@code ds:Manifest}) belong to other
     * structures and are ignored.
     */
    static List<Element> findInObjects(XMLSignature signature, String localName) {
        List<Element> result = new ArrayList<>();
        for (Element object : XMLUtils.selectDsNodes(signature.getElement().getFirstChild(),
                Constants._TAG_OBJECT)) {
            result.addAll(Arrays.asList(XMLUtils.selectNodes(object.getFirstChild(),
                    XAdESConstants.XADES_V132_NS, localName)));
        }
        return result;
    }

    /** Tells whether a same-document reference URI, as {@code #id} or XPointer, names this Id. */
    static boolean isReferenceToId(String uri, String id) {
        return ("#" + id).equals(uri)
                || ("#xpointer(id('" + id + "'))").equals(uri)
                || ("#xpointer(id(\"" + id + "\"))").equals(uri);
    }

    /**
     * Returns the {@code ds:X509Data} elements in {@code ds:KeyInfo} of a signature. Unlike
     * {@link XMLSignature#getKeyInfo()} this never creates a {@code ds:KeyInfo}.
     */
    static List<Element> findX509Data(Element signature) {
        List<Element> result = new ArrayList<>();
        for (Element keyInfo : XMLUtils.selectDsNodes(signature.getFirstChild(), Constants._TAG_KEYINFO)) {
            result.addAll(Arrays.asList(
                    XMLUtils.selectDsNodes(keyInfo.getFirstChild(), Constants._TAG_X509DATA)));
        }
        return result;
    }

    /** Tells whether one of the {@code ds:X509Data} elements contains exactly this certificate. */
    static boolean containsCertificate(List<Element> x509Data, byte[] encodedCertificate) {
        for (Element data : x509Data) {
            for (Element cert : XMLUtils.selectDsNodes(data.getFirstChild(), Constants._TAG_X509CERTIFICATE)) {
                try {
                    if (Arrays.equals(encodedCertificate, XMLUtils.decode(cert.getTextContent()))) {
                        return true;
                    }
                } catch (IllegalArgumentException e) {
                    // Not Base64, so not this certificate
                    continue;
                }
            }
        }
        return false;
    }
}
