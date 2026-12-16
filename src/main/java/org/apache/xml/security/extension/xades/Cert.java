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

import org.apache.xml.security.utils.XMLUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * Proxy for the {@code xades132:Cert} element.
 *
 * <p>Identifies a certificate by {@code CertDigest}, the digest of the DER-encoded certificate, using
 * {@code ds:DigestMethod} and {@code ds:DigestValue}. The optional {@code IssuerSerialV2} is not
 * written: ETSI EN 319 132-1 V1.3.1, clause 6.3, says baseline signatures should not include it.
 *
 * <pre>{@code
 * <xades132:Cert>
 *   <xades132:CertDigest>
 *     <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
 *     <ds:DigestValue>base64...</ds:DigestValue>
 *   </xades132:CertDigest>
 * </xades132:Cert>
 * }</pre>
 */
public class Cert extends XAdESElementProxy {

    public Cert(Document doc) {
        super(doc);
    }

    @Override
    public String getBaseLocalName() {
        return "Cert";
    }

    /**
     * Appends a {@code <xades132:CertDigest>} child containing the digest algorithm
     * and the base64-encoded digest value of the DER-encoded certificate.
     *
     * @param digestAlgorithmURI W3C URI of the digest algorithm (e.g. {@code XMLCipher.SHA256})
     * @param digestValue        the raw digest bytes
     */
    public void setCertDigest(String digestAlgorithmURI, byte[] digestValue) {
        Element certDigest = createXAdESChild("CertDigest");

        Element digestMethod = createDsChild("DigestMethod");
        digestMethod.setAttributeNS(null, "Algorithm", digestAlgorithmURI);
        certDigest.appendChild(digestMethod);

        Element digestValueEl = createDsChild("DigestValue");
        digestValueEl.setTextContent(XMLUtils.encodeToString(digestValue));
        certDigest.appendChild(digestValueEl);

        appendSelf(certDigest);
    }
}
