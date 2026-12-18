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
package org.apache.xml.security.utils;

import java.util.UUID;

/**
 * Generates random values for XML {@code Id} attributes.
 */
public final class IDGenerator {

    private static final String DEFAULT_PREFIX = "G";

    private IDGenerator() {
    }

    /**
     * Generates a random Id.
     *
     * @param prefix start of the Id, or {@code null} for a default one. It must begin with a letter or
     *               underscore, as an XML ID cannot begin with a digit; this is not checked
     * @return the prefix followed by a random UUID
     */
    public static String generateID(String prefix) {
        return (prefix == null ? DEFAULT_PREFIX : prefix) + UUID.randomUUID();
    }
}
