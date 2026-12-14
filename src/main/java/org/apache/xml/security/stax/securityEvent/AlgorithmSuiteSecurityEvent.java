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
package org.apache.xml.security.stax.securityEvent;


import org.apache.xml.security.stax.ext.XMLSecurityConstants;

/**
 */
public class AlgorithmSuiteSecurityEvent extends SecurityEvent {

    //@see http://docs.oasis-open.org/ws-sx/ws-securitypolicy/v1.3/os/ws-securitypolicy-1.3-spec-os.html
    //chapter 6.1

    private int keyLength;
    private boolean derivedKey = false;
    private String algorithmURI;
    private XMLSecurityConstants.AlgorithmUsage algorithmUsage;

    public AlgorithmSuiteSecurityEvent() {
        super(SecurityEventConstants.AlgorithmSuite);
    }

    /**
     * The length of the key in bits: the modulus length for RSA and DSA keys, the order length for EC
     * keys, the key size for secret keys and 255 or 448 for EdDSA keys. Post-quantum keys have no
     * comparable key length and report their parameter set instead: 512, 768 or 1024 for ML-KEM keys
     * and 44, 65 or 87 for ML-DSA keys. A listener that enforces a minimum asymmetric key length must
     * therefore handle ML-DSA and ML-KEM keys separately, e.g. by the algorithm URI, or it may reject them.
     *
     * @return the key length
     */
    public int getKeyLength() {
        return keyLength;
    }

    public void setKeyLength(int keyLength) {
        this.keyLength = keyLength;
    }

    public boolean isDerivedKey() {
        return derivedKey;
    }

    public void setDerivedKey(boolean derivedKey) {
        this.derivedKey = derivedKey;
    }

    public String getAlgorithmURI() {
        return algorithmURI;
    }

    public void setAlgorithmURI(String algorithmURI) {
        this.algorithmURI = algorithmURI;
    }

    public XMLSecurityConstants.AlgorithmUsage getAlgorithmUsage() {
        return algorithmUsage;
    }

    public void setAlgorithmUsage(XMLSecurityConstants.AlgorithmUsage algorithmUsage) {
        this.algorithmUsage = algorithmUsage;
    }
}
