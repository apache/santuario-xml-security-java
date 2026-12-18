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
 * Extension point that is called while a DOM {@link XMLSignature} is signed, before the digest values and
 * the signature value are computed. Register it with {@link XMLSignature#addPreProcessor}.
 *
 * <p>{@link #beforeSigning} may add XML content, such as XAdES {@code QualifyingProperties}, and
 * references to it, so that it is covered by the signature. After {@code beforeSigning} of all
 * pre-processors has returned, {@link #beforeDigest} is called on each of them, so that they can check the
 * final content.
 *
 * <p>A class may implement {@link SignaturePostProcessor} too, to take part in both phases.
 *
 * <p>If a method throws an {@link XMLSignatureException}, signing is aborted and the exception is propagated
 * to the caller of {@link XMLSignature#sign(java.security.Key)}. Changes already made to the signature
 * remain.
 */
@FunctionalInterface
public interface SignaturePreProcessor {

    /**
     * Called on each pre-processor, in registration order, before any digest value is computed.
     *
     * @param signature the signature being created; never {@code null}
     * @throws XMLSignatureException if processing fails and signing must be aborted
     */
    void beforeSigning(XMLSignature signature) throws XMLSignatureException;

    /**
     * Called on each pre-processor, in registration order, after {@link #beforeSigning} of all
     * pre-processors has returned and before the first digest value is computed. By default it does
     * nothing.
     *
     * <p>A pre-processor can use it to check that a later one has not invalidated what it has added. It
     * must only check the signature and not change it: the checks of other pre-processors may already have
     * run. If it throws, nothing has been digested or signed, but changes made by pre-processors remain.
     *
     * @param signature the signature being created; never {@code null}
     * @throws XMLSignatureException if the check fails and signing must be aborted
     */
    default void beforeDigest(XMLSignature signature) throws XMLSignatureException {
        // nothing to check by default
    }
}
