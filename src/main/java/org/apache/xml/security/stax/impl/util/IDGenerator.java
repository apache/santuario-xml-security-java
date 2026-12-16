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
package org.apache.xml.security.stax.impl.util;

/**
 * Generates random Ids for the StAX stack, such as those of {@code ds:Signature} and
 * {@code xenc:EncryptedData} elements and of security tokens.
 *
 * <p>This class only delegates to {@link org.apache.xml.security.utils.IDGenerator}. The DOM stack needs
 * the same Ids, but should not depend on an implementation class of the StAX stack.
 * This class is kept for the StAX code, and any external code, that already uses it. New code should use
 * the common class.
 */
public class IDGenerator {

    /**
     * Generates a random Id.
     *
     * @param prefix start of the Id, or {@code null} for a default one
     * @return the prefix followed by a random UUID
     * @see org.apache.xml.security.utils.IDGenerator#generateID(String)
     */
    public static String generateID(String prefix) {
        return org.apache.xml.security.utils.IDGenerator.generateID(prefix);
    }
}
