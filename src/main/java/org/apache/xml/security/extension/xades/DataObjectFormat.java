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
import org.w3c.dom.Element;

/**
 * Proxy for the {@code xades132:DataObjectFormat} element, which states the format of one signed data
 * object.
 *
 * <pre>{@code
 * <xades132:DataObjectFormat ObjectReference="#ref-xxx">
 *   <xades132:MimeType>text/xml</xades132:MimeType>
 * </xades132:DataObjectFormat>
 * }</pre>
 */
public class DataObjectFormat extends XAdESElementProxy {

    /**
     * @param referenceId {@code Id} of the {@code ds:Reference} of the data object
     * @param mimeType    MIME type of the data object
     * @param encoding    URI of the encoding of the data object, or {@code null}
     */
    public DataObjectFormat(Document doc, String referenceId, String mimeType, String encoding) {
        super(doc);
        getElement().setAttributeNS(null, "ObjectReference", "#" + referenceId);
        appendChild(XAdESConstants.TAG_MIME_TYPE, mimeType);
        if (encoding != null) {
            appendChild("Encoding", encoding);
        }
    }

    @Override
    public String getBaseLocalName() {
        return XAdESConstants.TAG_DATA_OBJECT_FORMAT;
    }

    private void appendChild(String localName, String value) {
        Element child = createXAdESChild(localName);
        child.setTextContent(value);
        appendSelf(child);
    }
}
