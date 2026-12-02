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
package org.apache.xml.security.stax.impl;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.apache.xml.security.stax.ext.DocumentContext;
import org.apache.xml.security.stax.ext.XMLSecurityConstants;

/**
 * A concrete DocumentContext Implementation
 *
 * The signed and encrypted regions the document is currently in are kept per key (the processor
 * that opened the region), so that regions opened with the same processor index cannot overwrite or
 * remove each other. A clone shares them with the original: sub chains work on the same document.
 */
public class DocumentContextImpl implements DocumentContext, Cloneable {

    private static final Comparator<ProtectedRegion> REGION_ORDER =
        Comparator.comparingInt((ProtectedRegion region) -> region.index).thenComparingLong(region -> region.sequence);

    private String encoding;
    private String baseURI;
    //shared with clones
    private final ProtectedRegions protectedRegions = new ProtectedRegions();

    /**
     * The regions by the key that opened them, with the number of open signed and encrypted regions
     * so that isInSignedContent() and isInEncryptedContent(), which run for every event, need no lock.
     */
    private static final class ProtectedRegions {
        private final Map<Object, ProtectedRegion> regions = new IdentityHashMap<>();
        private long sequence;
        private volatile int signedRegions;
        private volatile int encryptedRegions;

        synchronized void put(Object key, int index, XMLSecurityConstants.ContentType contentType) {
            //registering the same key again replaces its region rather than leaving the old one behind
            ProtectedRegion previous = regions.put(key, new ProtectedRegion(index, sequence++, contentType));
            count(previous, -1);
            count(regions.get(key), 1);
        }

        synchronized void remove(Object key) {
            count(regions.remove(key), -1);
        }

        private void count(ProtectedRegion region, int delta) {
            if (region == null) {
                return;
            }
            if (region.contentType == XMLSecurityConstants.ContentType.SIGNATURE) {
                signedRegions += delta;
            } else if (region.contentType == XMLSecurityConstants.ContentType.ENCRYPTION) {
                encryptedRegions += delta;
            }
        }

        synchronized List<ProtectedRegion> sorted() {
            List<ProtectedRegion> sortedRegions = new ArrayList<>(regions.values());
            sortedRegions.sort(REGION_ORDER);
            return sortedRegions;
        }
    }

    private static final class ProtectedRegion {
        private final int index;
        private final long sequence;
        private final XMLSecurityConstants.ContentType contentType;

        ProtectedRegion(int index, long sequence, XMLSecurityConstants.ContentType contentType) {
            this.index = index;
            this.sequence = sequence;
            this.contentType = contentType;
        }
    }

    @Override
    public String getEncoding() {
        return encoding;
    }

    public void setEncoding(String encoding) {
        this.encoding = encoding;
    }

    @Override
    public String getBaseURI() {
        return baseURI;
    }

    public void setBaseURI(String baseURI) {
        this.baseURI = baseURI;
    }

    private void setIsInContent(int index, Object key, XMLSecurityConstants.ContentType contentType) {
        protectedRegions.put(key, index, contentType);
    }

    private void unsetIsInContent(Object key) {
        protectedRegions.remove(key);
    }

    private List<ProtectedRegion> getSortedRegions() {
        return protectedRegions.sorted();
    }

    @Override
    public void setIsInEncryptedContent(int index, Object key) {
        setIsInContent(index, key, XMLSecurityConstants.ContentType.ENCRYPTION);
    }

    @Override
    public void unsetIsInEncryptedContent(Object key) {
        unsetIsInContent(key);
    }

    @Override
    public boolean isInEncryptedContent() {
        return protectedRegions.encryptedRegions > 0;
    }

    @Override
    public void setIsInSignedContent(int index, Object key) {
        setIsInContent(index, key, XMLSecurityConstants.ContentType.SIGNATURE);
    }

    @Override
    public void unsetIsInSignedContent(Object key) {
        unsetIsInContent(key);
    }

    @Override
    public boolean isInSignedContent() {
        return protectedRegions.signedRegions > 0;
    }

    @Override
    public List<XMLSecurityConstants.ContentType> getProtectionOrder() {
        List<XMLSecurityConstants.ContentType> protectionOrder = new ArrayList<>();
        for (ProtectedRegion region : getSortedRegions()) {
            protectionOrder.add(region.contentType);
        }
        return protectionOrder;
    }

    /**
     * Returns the content types of the current regions by processor index. Where regions share an
     * index, only the one opened last is included; use getProtectionOrder() for all of them.
     */
    @Override
    public Map<Integer, XMLSecurityConstants.ContentType> getContentTypeMap() {
        Map<Integer, XMLSecurityConstants.ContentType> contentTypeMap = new TreeMap<>();
        for (ProtectedRegion region : getSortedRegions()) {
            contentTypeMap.put(region.index, region.contentType);
        }
        return Collections.unmodifiableMap(contentTypeMap);
    }

    protected void setContentTypeMap(Map<Integer, XMLSecurityConstants.ContentType> contentTypeMap) {
        for (Map.Entry<Integer, XMLSecurityConstants.ContentType> entry : contentTypeMap.entrySet()) {
            setIsInContent(entry.getKey(), new Object(), entry.getValue());
        }
    }

    @Override
    public DocumentContextImpl clone() throws CloneNotSupportedException {
        //the clone shares the protected regions with this context
        return (DocumentContextImpl)super.clone();
    }
}
