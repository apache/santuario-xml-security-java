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

import java.util.Set;
import java.util.stream.Stream;
import java.util.stream.Collectors;

import org.apache.xml.security.stax.ext.AbstractInputProcessor;
import org.apache.xml.security.stax.ext.InputProcessorChain;
import org.apache.xml.security.stax.ext.XMLSecurityProperties;
import org.apache.xml.security.stax.ext.stax.XMLSecEvent;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests that AbstractInputProcessor keeps every processor it is told to run before or after,
 * not just the last one.
 */
class AbstractInputProcessorTest {

    @Test
    void testBeforeAndAfterProcessorsAccumulate() {
        TestInputProcessor processor = new TestInputProcessor();
        assertTrue(processor.getBeforeProcessors().isEmpty());
        assertTrue(processor.getAfterProcessors().isEmpty());

        processor.addBeforeProcessor("before1");
        processor.addBeforeProcessor("before2");
        processor.addAfterProcessor("after1");
        processor.addAfterProcessor("after2");

        assertEquals(Stream.of("before1", "before2").collect(Collectors.toSet()), processor.getBeforeProcessors());
        assertEquals(Stream.of("after1", "after2").collect(Collectors.toSet()), processor.getAfterProcessors());
    }

    private static final class TestInputProcessor extends AbstractInputProcessor {

        TestInputProcessor() {
            super(new XMLSecurityProperties());
        }

        @Override
        public XMLSecEvent processHeaderEvent(InputProcessorChain inputProcessorChain) {
            return null;
        }

        @Override
        public XMLSecEvent processEvent(InputProcessorChain inputProcessorChain) {
            return null;
        }
    }
}
