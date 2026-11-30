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
package org.apache.xml.security.test.stax;

import java.util.Arrays;
import java.util.List;

import org.apache.xml.security.stax.ext.XMLSec;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;

/**
 * Tests that the validated copy of the security properties does not share the
 * caller's list of actions.
 */
class XMLSecurityPropertiesCopyTest {

    @Test
    void testValidatedPropertiesDoNotShareActions() throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.addAction(XMLSecurityConstants.SIGNATURE);

        XMLSecurityProperties validated = XMLSec.validateAndApplyDefaultsToOutboundSecurityProperties(properties);
        assertNotSame(properties.getActions(), validated.getActions());

        //changing the caller's properties afterwards must not change the validated configuration
        properties.addAction(XMLSecurityConstants.SIGNATURE);
        properties.addAction(XMLSecurityConstants.ENCRYPTION);
        assertEquals(Arrays.asList(XMLSecurityConstants.SIGNATURE), validated.getActions());
    }

    @Test
    void testNullActionsAreCopied() throws Exception {
        XMLSecurityProperties properties = new XMLSecurityProperties();
        properties.setActions(null);

        XMLSecurityProperties copy = XMLSec.validateAndApplyDefaultsToInboundSecurityProperties(properties);
        copy.addAction(XMLSecurityConstants.ENCRYPTION);
        assertEquals(Arrays.asList(XMLSecurityConstants.ENCRYPTION), copy.getActions());
        assertEquals(null, properties.getActions());
    }
}
