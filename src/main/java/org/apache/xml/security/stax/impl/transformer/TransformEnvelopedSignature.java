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
package org.apache.xml.security.stax.impl.transformer;

import java.io.InputStream;
import java.util.Map;

import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;

import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.stax.XMLSecEvent;
import org.apache.xml.security.stax.ext.stax.XMLSecStartElement;

/**
 * The enveloped signature transform removes the ds:Signature element that contains the Reference
 * it is a transform of, and nothing else. Which element that is must be set with the
 * ENCLOSING_SIGNATURE property; without it, no element is removed.
 */
public class TransformEnvelopedSignature extends TransformIdentity {

    /**
     * The XMLSecStartElement of the ds:Signature element that contains the Reference.
     */
    public static final String ENCLOSING_SIGNATURE = "enclosingSignature";

    private XMLSecStartElement enclosingSignature;
    // depth within the ds:Signature element being removed; 0 when outside it
    private int depthInSignature;

    @Override
    public void setProperties(Map<String, Object> properties) throws XMLSecurityException {
        for (String key : properties.keySet()) {
            if (!ENCLOSING_SIGNATURE.equals(key)) {
                throw new UnsupportedOperationException("no properties supported");
            }
        }
        this.enclosingSignature = (XMLSecStartElement) properties.get(ENCLOSING_SIGNATURE);
    }

    @Override
    public XMLSecurityConstants.TransformMethod getPreferredTransformMethod(XMLSecurityConstants.TransformMethod forInput) {
        switch (forInput) {
            case XMLSecEvent:
                return XMLSecurityConstants.TransformMethod.XMLSecEvent;
            case InputStream:
                return XMLSecurityConstants.TransformMethod.XMLSecEvent;
            default:
                throw new IllegalArgumentException("Unsupported class " + forInput.name());
        }
    }

    @Override
    public void transform(XMLSecEvent xmlSecEvent) throws XMLStreamException {
        int eventType = xmlSecEvent.getEventType();
        if (depthInSignature > 0) {
            // inside the removed Signature: drop everything, including any nested elements
            // (and nested Signature elements) until its own end tag
            if (XMLStreamConstants.START_ELEMENT == eventType) {
                depthInSignature++;
            } else if (XMLStreamConstants.END_ELEMENT == eventType) {
                depthInSignature--;
            }
            return;
        }
        // only the enclosing Signature is removed: any other ds:Signature element is part of the
        // signed content
        if (XMLStreamConstants.START_ELEMENT == eventType && enclosingSignature != null
            && xmlSecEvent == enclosingSignature
            && XMLSecurityConstants.TAG_dsig_Signature.equals(xmlSecEvent.asStartElement().getName())) {
            depthInSignature = 1;
            return;
        }
        super.transform(xmlSecEvent);
    }

    @Override
    public void transform(InputStream inputStream) throws XMLStreamException {
        //there is no use case at the moment but can be implemented if needed
        throw new UnsupportedOperationException("transform(InputStream) not supported");
    }
}
