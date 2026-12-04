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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.time.Duration;
import java.util.Random;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.xml.security.stax.impl.util.DecryptionPipe;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class DecryptionPipeTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(30);

    @Test
    void testArrayBounds() throws Exception {
        DecryptionPipe pipe = new DecryptionPipe(4);
        InputStream in = pipe.getInputStream();
        OutputStream out = pipe.getOutputStream();
        byte[] bytes = {1, 2, 3, 4};

        assertThrows(NullPointerException.class, () -> in.read(null, 0, 0));
        assertThrows(NullPointerException.class, () -> out.write(null, 0, 0));
        int[][] invalidRanges = {
            {-1, 1}, {0, -1}, {5, 0}, {4, 1}, {1, 4},
            {Integer.MAX_VALUE, Integer.MAX_VALUE}
        };
        for (int[] range : invalidRanges) {
            assertThrows(IndexOutOfBoundsException.class, () -> in.read(bytes, range[0], range[1]));
            assertThrows(IndexOutOfBoundsException.class, () -> out.write(bytes, range[0], range[1]));
        }

        assertEquals(0, in.read(bytes, bytes.length, 0));
        out.write(bytes, bytes.length, 0);
        out.write(bytes, 1, 2);
        byte[] result = new byte[4];
        assertEquals(2, in.read(result, 1, 2));
        assertArrayEquals(new byte[] {0, 2, 3, 0}, result);
    }

    /**
     * With nested encrypted content, a decryption thread reads from the pipe of the enclosing
     * content and then ends, while the writer still has bytes to write and the main thread goes on
     * reading. java.io.PipedInputStream fails the writer in that case ("Read end dead").
     */
    @Test
    void testWriteAfterReadingThreadEnded() throws Exception {
        assertTimeoutPreemptively(TIMEOUT, () -> {
            DecryptionPipe pipe = new DecryptionPipe(16);
            OutputStream out = pipe.getOutputStream();
            InputStream in = pipe.getInputStream();

            out.write(new byte[] {1, 2, 3});
            byte[] firstRead = new byte[3];
            Thread reader = new Thread(() -> {
                try {
                    assertEquals(3, in.read(firstRead));
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            });
            reader.start();
            reader.join();
            assertArrayEquals(new byte[] {1, 2, 3}, firstRead);

            // the thread that last read has ended
            out.write(new byte[] {4, 5});
            out.close();

            assertEquals(4, in.read());
            assertEquals(5, in.read());
            assertEquals(-1, in.read());
        });
    }

    /**
     * Data written in chunks of any size by one thread arrives complete and in order.
     */
    @Test
    void testTransfer() throws Exception {
        assertTimeoutPreemptively(TIMEOUT, () -> {
            byte[] data = new byte[1_000_000];
            Random random = new Random(42);
            random.nextBytes(data);
            DecryptionPipe pipe = new DecryptionPipe(8192 * 5);

            AtomicReference<Throwable> failure = new AtomicReference<>();
            Thread writer = new Thread(() -> {
                Random chunks = new Random(7);
                try (OutputStream out = pipe.getOutputStream()) {
                    int off = 0;
                    while (off < data.length) {
                        int len = Math.min(data.length - off, 1 + chunks.nextInt(100_000));
                        if (len == 1) {
                            out.write(data[off]);
                        } else {
                            out.write(data, off, len);
                        }
                        off += len;
                    }
                } catch (Throwable t) {
                    failure.set(t);
                }
            });
            writer.start();

            ByteArrayOutputStream received = new ByteArrayOutputStream();
            Random chunks = new Random(11);
            InputStream in = pipe.getInputStream();
            byte[] buffer = new byte[70_000];
            int n;
            while ((n = in.read(buffer, 0, 1 + chunks.nextInt(buffer.length))) != -1) {
                received.write(buffer, 0, n);
            }
            writer.join();
            assertNull(failure.get());
            assertArrayEquals(data, received.toByteArray());
        });
    }

    /**
     * Closing the input side stops a writer that waits for space.
     */
    @Test
    void testCloseInputStopsWriter() throws Exception {
        assertTimeoutPreemptively(TIMEOUT, () -> {
            DecryptionPipe pipe = new DecryptionPipe(4);
            AtomicReference<Throwable> failure = new AtomicReference<>();
            Thread writer = new Thread(() -> {
                try {
                    pipe.getOutputStream().write(new byte[100]);
                } catch (Throwable t) {
                    failure.set(t);
                }
            });
            writer.start();
            waitUntilBlocked(writer);

            pipe.getInputStream().close();
            writer.join();
            assertInstanceOf(IOException.class, failure.get());
            assertThrows(IOException.class, () -> pipe.getInputStream().read());
        });
    }

    /**
     * Interrupting a writer that waits for space stops it.
     */
    @Test
    void testInterruptStopsWriter() throws Exception {
        assertTimeoutPreemptively(TIMEOUT, () -> {
            DecryptionPipe pipe = new DecryptionPipe(4);
            AtomicReference<Throwable> failure = new AtomicReference<>();
            Thread writer = new Thread(() -> {
                try {
                    pipe.getOutputStream().write(new byte[100]);
                } catch (Throwable t) {
                    failure.set(t);
                }
            });
            writer.start();
            waitUntilBlocked(writer);

            writer.interrupt();
            writer.join();
            assertInstanceOf(InterruptedIOException.class, failure.get());
        });
    }

    /**
     * A reader does not wait forever when the writer has ended without closing the pipe.
     */
    @Test
    void testWriterEndedWithoutClose() throws Exception {
        assertTimeoutPreemptively(TIMEOUT, () -> {
            DecryptionPipe pipe = new DecryptionPipe(16);
            Thread writer = new Thread(() -> {
                try {
                    pipe.getOutputStream().write(new byte[] {1});
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            });
            writer.start();
            writer.join();

            InputStream in = pipe.getInputStream();
            assertEquals(1, in.read());
            IOException e = assertThrows(IOException.class, in::read);
            assertEquals("Write end dead", e.getMessage());
        });
    }

    private static void waitUntilBlocked(Thread thread) throws InterruptedException {
        while (thread.getState() != Thread.State.WAITING && thread.getState() != Thread.State.TIMED_WAITING) {
            Thread.sleep(10);
        }
    }
}
