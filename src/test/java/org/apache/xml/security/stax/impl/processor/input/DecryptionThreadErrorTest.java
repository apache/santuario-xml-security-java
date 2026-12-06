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
package org.apache.xml.security.stax.impl.processor.input;

import java.io.InputStream;
import java.lang.reflect.Proxy;
import java.time.Duration;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

import org.apache.xml.security.stax.ext.InputProcessorChain;
import org.apache.xml.security.stax.impl.stax.XMLSecCharactersImpl;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

/**
 * An Error in the decryption thread before it has written anything must still end the decrypted
 * stream, so that the thread reading it does not wait forever.
 */
class DecryptionThreadErrorTest {

    @BeforeAll
    static void setUp() {
        org.apache.xml.security.stax.ext.XMLSec.init();
    }

    @Test
    void testErrorBeforeFirstWriteClosesPipe() throws Exception {
        Error error = new OutOfMemoryError("test");
        // The chain fails while the thread fetches the next CipherValue event
        InputProcessorChain chain = (InputProcessorChain) Proxy.newProxyInstance(
            getClass().getClassLoader(), new Class<?>[] {InputProcessorChain.class},
            (proxy, method, args) -> {
                if ("processEvent".equals(method.getName())) {
                    throw error;
                }
                return null;
            });

        AbstractDecryptInputProcessor.DecryptionThread decryptionThread =
            new AbstractDecryptInputProcessor.DecryptionThread(chain, false,
                new XMLSecCharactersImpl("AAAAAAAAAAAAAAAA", false, false, false, null));
        KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
        keyGenerator.init(128);
        decryptionThread.setSecretKey(keyGenerator.generateKey());
        // GCM buffers all of its output, so nothing reaches the pipe before the Error
        decryptionThread.setSymmetricCipher(Cipher.getInstance("AES/GCM/NoPadding"));
        decryptionThread.setIvLength(12);

        Throwable[] uncaught = new Throwable[1];
        Thread thread = new Thread(decryptionThread);
        thread.setUncaughtExceptionHandler((t, e) -> uncaught[0] = e);
        thread.start();

        try (InputStream in = decryptionThread.getPipedInputStream()) {
            // Before the fix this read never returned
            int read = assertTimeoutPreemptively(Duration.ofSeconds(10), () -> in.read());
            assertEquals(-1, read);
        }
        thread.join(10_000);
        assertSame(error, uncaught[0]);
    }
}
