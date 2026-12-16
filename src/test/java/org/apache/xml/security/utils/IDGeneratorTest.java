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

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IDGeneratorTest {

    private static final String UUID_PATTERN = "[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}";

    @Test
    void prefixIsUsed() {
        String id = IDGenerator.generateID("sig-");
        assertTrue(id.matches("sig-" + UUID_PATTERN), id);
        assertNotEquals(id, IDGenerator.generateID("sig-"));
    }

    @Test
    void nullPrefixGivesValidXmlId() {
        String id = IDGenerator.generateID(null);
        assertTrue(id.matches("G" + UUID_PATTERN), id);
    }

    @Test
    void staxGeneratorGivesSameFormat() {
        String id = org.apache.xml.security.stax.impl.util.IDGenerator.generateID(null);
        assertTrue(id.matches("G" + UUID_PATTERN), id);
        id = org.apache.xml.security.stax.impl.util.IDGenerator.generateID("EK");
        assertTrue(id.matches("EK" + UUID_PATTERN), id);
    }
}
