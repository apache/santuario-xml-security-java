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

import org.w3c.dom.Document;

/**
 * Proxy for the {@code xades132:SigningCertificateV2} element, which replaces the deprecated
 * {@code SigningCertificate}.
 *
 * <p>Contains one or more {@link Cert} children, the first of which identifies the signing certificate.
 */
public class SigningCertificateV2 extends XAdESElementProxy {

    public SigningCertificateV2(Document doc) {
        super(doc);
    }

    @Override
    public String getBaseLocalName() {
        return XAdESConstants.TAG_SIGNING_CERTIFICATE_V2;
    }

    public void addCert(Cert cert) {
        appendSelf(cert);
    }
}
