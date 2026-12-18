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
package org.apache.xml.security.extension.xades;

import org.apache.xml.security.Init;
import org.apache.xml.security.c14n.Canonicalizer;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.test.dom.TestUtils;
import org.apache.xml.security.testutils.SelfSignedCertGenerator;
import org.apache.xml.security.transforms.Transforms;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import javax.xml.XMLConstants;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests how {@link XAdESBBValidator} loads and uses its schemas. This is a class of its own because
 * surefire runs each test class in a new JVM: {@link #setup()} needs to be the first use of the validator.
 */
class XAdESSchemaLoadingTest {

    private static final String XADES_V141_NS = "http://uri.etsi.org/01903/v1.4.1#";

    private static KeyPair keyPair;
    private static X509Certificate cert;

    @BeforeAll
    static void setup() throws Exception {
        Init.init();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        keyPair = kpg.generateKeyPair();
        cert = SelfSignedCertGenerator.generate(keyPair, "SHA256withRSA", "CN=SchemaTest", 365);

        // Initialise the validator class, and so its schema, without a context class loader
        withContextClassLoader(null, XAdESBBValidator::new);
    }

    @Test
    void schemaIsLoadedWithoutContextClassLoader() throws Exception {
        XAdESValidationResult result = new XAdESBBValidator().validate(sign(), cert);
        assertTrue(result.isValid(), "violations: " + result.getViolations());
    }

    @Test
    void contextClassLoaderCannotReplaceSchemas() {
        ClassLoader shadowing = new ClassLoader(getClass().getClassLoader()) {
            @Override
            public URL getResource(String name) {
                assertFalse(name.contains("bindings/schemas"), "Schema requested from the context class loader");
                return super.getResource(name);
            }

            @Override
            public InputStream getResourceAsStream(String name) {
                assertFalse(name.contains("bindings/schemas"), "Schema requested from the context class loader");
                return super.getResourceAsStream(name);
            }
        };
        withContextClassLoader(shadowing,
                () -> assertNotNull(XAdESBBValidator.loadSchema(XAdESBBValidator.XADES_V141_SCHEMA)));
    }

    // datatypes.dtd exists but is not a schema
    @ParameterizedTest
    @ValueSource(strings = {"missing.xsd", "datatypes.dtd"})
    void unusableSchemaMakesResultInvalid(String resource) throws Exception {
        assertNull(XAdESBBValidator.loadSchema(resource));

        XAdESValidationResult result = new XAdESBBValidator(true, null).validate(sign(), cert);
        assertTrue(result.isXAdESPresent());
        assertFalse(result.isValid());
        assertTrue(result.getViolations().stream().anyMatch(v -> v.contains("schema not available")),
                "violations: " + result.getViolations());
    }

    @Test
    void resolverOnlyProvidesTheImportedSchemas() throws Exception {
        XAdESBBValidator.SchemaResourceResolver resolver = new XAdESBBValidator.SchemaResourceResolver();
        for (String name : new String[] {"xmldsig-core-schema.xsd", "XAdES01903v132-201601.xsd"}) {
            try (InputStream is = resolver.resolveResource(null, null, null, name, null).getByteStream()) {
                assertNotNull(is);
            }
        }
        // xenc-schema.xsd is bundled too, but the XAdES schemas do not import it
        for (String name : new String[] {null, "xenc-schema.xsd", "../schemas/xmldsig-core-schema.xsd",
                "file:///etc/passwd", "http://localhost/evil.xsd"}) {
            assertThrows(IllegalStateException.class,
                    () -> resolver.resolveResource(null, null, null, name, null), "systemId: " + name);
        }
    }

    @Test
    void schemaLocationInSignatureIsNotFetched() throws Exception {
        XMLSignature sig = sign();
        Element property = addUnsignedProperty(sig, "urn:evil", "evil:Property");
        try (ServerSocket server = new ServerSocket(0, 10, InetAddress.getLoopbackAddress())) {
            AtomicInteger connections = countConnections(server);
            String url = "http://" + server.getInetAddress().getHostAddress() + ":" + server.getLocalPort() + "/evil.xsd";
            findQualifyingProperties(sig).setAttributeNS(XMLConstants.W3C_XML_SCHEMA_INSTANCE_NS_URI,
                    "xsi:schemaLocation", "urn:evil " + url + " " + XAdESConstants.XADES_V132_NS + " " + url);
            property.setAttributeNS(XMLConstants.W3C_XML_SCHEMA_INSTANCE_NS_URI,
                    "xsi:schemaLocation", "urn:evil " + url);

            XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);

            assertTrue(result.isXAdESPresent());
            assertEquals(0, connections.get(), "xsi:schemaLocation must not be fetched");
        }
    }

    @Test
    void unsignedV141PropertyIsAccepted() throws Exception {
        XMLSignature sig = sign();
        addUnsignedProperty(sig, XADES_V141_NS, "xades141:TimeStampValidationData");

        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);
        assertTrue(result.isValid(), "violations: " + result.getViolations());
    }

    @Test
    void unsignedV141PropertyIsValidated() throws Exception {
        XMLSignature sig = sign();
        Element property = addUnsignedProperty(sig, XADES_V141_NS, "xades141:TimeStampValidationData");
        property.appendChild(property.getOwnerDocument().createElementNS(XADES_V141_NS, "xades141:Unknown"));

        XAdESValidationResult result = new XAdESBBValidator().validate(sig, cert);
        assertFalse(result.isValid());
        assertTrue(result.getViolations().stream().anyMatch(v -> v.startsWith("XSD error")),
                "violations: " + result.getViolations());
    }

    private static void withContextClassLoader(ClassLoader loader, Runnable action) {
        Thread thread = Thread.currentThread();
        ClassLoader original = thread.getContextClassLoader();
        thread.setContextClassLoader(loader);
        try {
            action.run();
        } finally {
            thread.setContextClassLoader(original);
        }
    }

    private static AtomicInteger countConnections(ServerSocket server) {
        AtomicInteger connections = new AtomicInteger();
        Thread thread = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    connections.incrementAndGet();
                } catch (IOException e) {
                    return; // closed by the test
                }
            }
        });
        thread.setDaemon(true);
        thread.start();
        return connections;
    }

    private static XMLSignature sign() throws Exception {
        Document doc = TestUtils.newDocument();
        Element root = doc.createElementNS(null, "Root");
        doc.appendChild(root);
        XMLSignature sig = new XMLSignature(doc, null, XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256,
                Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        root.appendChild(sig.getElement());
        Transforms transforms = new Transforms(doc);
        transforms.addTransform(Transforms.TRANSFORM_ENVELOPED_SIGNATURE);
        sig.addDocument("", transforms, XMLCipher.SHA256);
        sig.addKeyInfo(cert);
        sig.addPreProcessor(XAdESSignatureProcessor.builder(cert)
                .withDefaultMimeType("text/xml")
                .addReferenceTransformAlgorithm(Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS)
                .build());
        sig.sign(keyPair.getPrivate());
        return sig;
    }

    private static Element findQualifyingProperties(XMLSignature sig) {
        return (Element) sig.getElement().getElementsByTagNameNS(
                XAdESConstants.XADES_V132_NS, "QualifyingProperties").item(0);
    }

    /** Adds an element to {@code UnsignedSignatureProperties}; this does not break the signature. */
    private static Element addUnsignedProperty(XMLSignature sig, String namespace, String qualifiedName) {
        Element qualifyingProps = findQualifyingProperties(sig);
        Document doc = qualifyingProps.getOwnerDocument();
        Element property = doc.createElementNS(namespace, qualifiedName);
        qualifyingProps
                .appendChild(doc.createElementNS(XAdESConstants.XADES_V132_NS, "xades132:UnsignedProperties"))
                .appendChild(doc.createElementNS(XAdESConstants.XADES_V132_NS, "xades132:UnsignedSignatureProperties"))
                .appendChild(property);
        return property;
    }
}
