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

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;

/**
 * A bounded pipe between the thread that writes decrypted bytes and the threads that read them.
 * <p></p>
 * Unlike {@link java.io.PipedInputStream}, it does not fail when the thread that last read from
 * it has ended. With nested encrypted content, a decryption thread reads the decrypted content
 * of the enclosing EncryptedData and then ends, while the main thread goes on reading the same
 * content; a {@link java.io.PipedInputStream} could then fail the writer with "Read end dead".
 * Reading stops the writer only by closing the input side, or by interrupting the writer.
 */
public final class DecryptionPipe {

    private final byte[] buffer;
    private final InputStream inputStream = new PipeInputStream();
    private final OutputStream outputStream = new PipeOutputStream();
    private int readPosition;
    private int count;
    private boolean writerClosed;
    private boolean readerClosed;
    private Thread writer;
    // number of threads waiting in read or write, so that only they are notified
    private int waiting;

    public DecryptionPipe(int size) {
        if (size <= 0) {
            throw new IllegalArgumentException("Pipe size <= 0");
        }
        this.buffer = new byte[size];
    }

    public InputStream getInputStream() {
        return inputStream;
    }

    public OutputStream getOutputStream() {
        return outputStream;
    }

    private static void checkBounds(int off, int len, int size) {
        if (off < 0 || len < 0 || off > size - len) {
            throw new IndexOutOfBoundsException();
        }
    }

    private synchronized int read(byte[] b, int off, int len) throws IOException {
        checkBounds(off, len, b.length);
        if (len == 0) {
            return 0;
        }
        while (count == 0) {
            if (readerClosed) {
                throw new IOException("Pipe closed");
            }
            if (writerClosed) {
                return -1;
            }
            // the writer ended without closing the pipe, nothing more can come
            if (writer != null && !writer.isAlive()) {
                throw new IOException("Write end dead");
            }
            await(1000);
        }
        if (readerClosed) {
            throw new IOException("Pipe closed");
        }
        int n = Math.min(len, count);
        int first = Math.min(n, buffer.length - readPosition);
        System.arraycopy(buffer, readPosition, b, off, first);
        System.arraycopy(buffer, 0, b, off + first, n - first);
        readPosition = (readPosition + n) % buffer.length;
        count -= n;
        wakeUp();
        return n;
    }

    private synchronized void write(byte[] b, int off, int len) throws IOException {
        checkBounds(off, len, b.length);
        if (writer == null) {
            writer = Thread.currentThread();
        }
        int offset = off;
        int remaining = len;
        while (remaining > 0) {
            if (writerClosed || readerClosed) {
                throw new IOException("Pipe closed");
            }
            if (count == buffer.length) {
                wakeUp();
                await(0);
                continue;
            }
            int writePosition = (readPosition + count) % buffer.length;
            int n = Math.min(remaining, Math.min(buffer.length - count, buffer.length - writePosition));
            System.arraycopy(b, offset, buffer, writePosition, n);
            count += n;
            offset += n;
            remaining -= n;
        }
        wakeUp();
    }

    private void await(long timeout) throws InterruptedIOException {
        waiting++;
        try {
            wait(timeout);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException();
        } finally {
            waiting--;
        }
    }

    private void wakeUp() {
        if (waiting > 0) {
            notifyAll();
        }
    }

    private synchronized int available() throws IOException {
        if (readerClosed) {
            throw new IOException("Pipe closed");
        }
        return count;
    }

    private synchronized void closeReader() {
        readerClosed = true;
        notifyAll();
    }

    private synchronized void closeWriter() {
        writerClosed = true;
        notifyAll();
    }

    private final class PipeInputStream extends InputStream {

        private final byte[] single = new byte[1];

        @Override
        public int read() throws IOException {
            synchronized (single) {
                int n = DecryptionPipe.this.read(single, 0, 1);
                return n == -1 ? -1 : single[0] & 0xff;
            }
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            return DecryptionPipe.this.read(b, off, len);
        }

        @Override
        public int available() throws IOException {
            return DecryptionPipe.this.available();
        }

        @Override
        public void close() {
            closeReader();
        }
    }

    private final class PipeOutputStream extends OutputStream {

        @Override
        public void write(int b) throws IOException {
            DecryptionPipe.this.write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            DecryptionPipe.this.write(b, off, len);
        }

        @Override
        public void close() {
            closeWriter();
        }
    }
}
