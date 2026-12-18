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
package org.apache.xml.security.extension;

import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.signature.XMLSignatureException;

/**
 * Extension point that is called while a DOM {@link XMLSignature} is signed, after the
 * {@code ds:SignatureValue} has been set. Register it with {@link XMLSignature#addPostProcessor}.
 *
 * <p>It may read the final signature value, for example to request a signature timestamp for XAdES-T. It
 * must not change anything that the signature covers, as that would invalidate it.
 *
 * <p>A class may implement {@link SignaturePreProcessor} too, to take part in both phases.
 *
 * <p>If it throws an {@link XMLSignatureException}, the exception is propagated to the caller of
 * {@link XMLSignature#sign(java.security.Key)}. The signature value has already been set then, so the
 * caller must discard the signature.
 */
@FunctionalInterface
public interface SignaturePostProcessor {

    /**
     * Called on each post-processor, in registration order, after the {@code ds:SignatureValue} has been
     * set.
     *
     * @param signature the signature that has just been created; never {@code null}
     * @throws XMLSignatureException if processing fails
     */
    void afterSigning(XMLSignature signature) throws XMLSignatureException;
}
