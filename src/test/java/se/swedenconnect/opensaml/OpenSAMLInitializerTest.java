/*
 * Copyright 2016-2026 Sweden Connect
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package se.swedenconnect.opensaml;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.core.xml.XMLRuntimeException;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.xmlsec.config.DecryptionParserPool;

import net.shibboleth.shared.codec.Base64Support;
import net.shibboleth.shared.xml.ParserPool;
import net.shibboleth.shared.xml.impl.BasicParserPool;

import se.swedenconnect.opensaml.xmlsec.config.SAML2IntSecurityConfiguration;

/**
 * Test cases for {@code OpenSAMLInitializer}.
 *
 * @author Martin Lindström (martin@idsec.se)
 * @author Stefan Santesson (stefan@idsec.se)
 */
public class OpenSAMLInitializerTest {

  @Test
  public void testInitSecurityExtensions() {

    // Try creating OpenSAML object. Should not be possible. Another test class running before this one
    // in the same JVM may already have initialized OpenSAML, and then this check can not be made.
    if (!OpenSAMLInitializer.getInstance().isInitialized()) {
      Assertions.assertThrows(XMLRuntimeException.class, () -> {
        XMLObjectSupport.buildXMLObject(Issuer.DEFAULT_ELEMENT_NAME);
      });
    }

    Assertions.assertDoesNotThrow(() -> {
      OpenSAMLInitializer.getInstance()
          .initialize(
              new OpenSAMLSecurityDefaultsConfig(new SAML2IntSecurityConfiguration()),
              new OpenSAMLSecurityExtensionConfig());

      // Now, it should work
      XMLObjectSupport.buildXMLObject(Issuer.DEFAULT_ELEMENT_NAME);
    });

    // The global and decryption parser pools should use the element attribute limit
    final BasicParserPool globalPool = (BasicParserPool) XMLObjectProviderRegistrySupport.getParserPool();
    Assertions.assertEquals(OpenSAMLInitializer.DEFAULT_ELEMENT_ATTRIBUTE_LIMIT,
        globalPool.getBuilderAttributes().get("jdk.xml.elementAttributeLimit"));

    final BasicParserPool decryptionPool =
        (BasicParserPool) ConfigurationService.get(DecryptionParserPool.class).getParserPool();
    Assertions.assertEquals(OpenSAMLInitializer.DEFAULT_ELEMENT_ATTRIBUTE_LIMIT,
        decryptionPool.getBuilderAttributes().get("jdk.xml.elementAttributeLimit"));
  }

  @Test
  public void testDefaultParserPoolLimits() throws Exception {
    final String limit = System.getProperty(OpenSAMLInitializer.ELEMENT_ATTRIBUTE_LIMIT_PROPERTY);
    final String depth = System.getProperty(OpenSAMLInitializer.MAX_ELEMENT_DEPTH_PROPERTY);
    try {
      System.clearProperty(OpenSAMLInitializer.ELEMENT_ATTRIBUTE_LIMIT_PROPERTY);
      System.clearProperty(OpenSAMLInitializer.MAX_ELEMENT_DEPTH_PROPERTY);

      BasicParserPool pool = (BasicParserPool) OpenSAMLInitializer.createDefaultParserPool();
      Assertions.assertEquals(OpenSAMLInitializer.DEFAULT_ELEMENT_ATTRIBUTE_LIMIT,
          pool.getBuilderAttributes().get("jdk.xml.elementAttributeLimit"));
      Assertions.assertEquals(OpenSAMLInitializer.DEFAULT_MAX_ELEMENT_DEPTH,
          pool.getBuilderAttributes().get("jdk.xml.maxElementDepth"));

      System.setProperty(OpenSAMLInitializer.ELEMENT_ATTRIBUTE_LIMIT_PROPERTY, "200");
      System.setProperty(OpenSAMLInitializer.MAX_ELEMENT_DEPTH_PROPERTY, "50");

      pool = (BasicParserPool) OpenSAMLInitializer.createDefaultParserPool();
      Assertions.assertEquals(200, pool.getBuilderAttributes().get("jdk.xml.elementAttributeLimit"));
      Assertions.assertEquals(50, pool.getBuilderAttributes().get("jdk.xml.maxElementDepth"));
    }
    finally {
      restoreProperty(OpenSAMLInitializer.ELEMENT_ATTRIBUTE_LIMIT_PROPERTY, limit);
      restoreProperty(OpenSAMLInitializer.MAX_ELEMENT_DEPTH_PROPERTY, depth);
    }
  }

  @Test
  public void testBase64SanitizeWhitespace() throws Exception {
    OpenSAMLInitializer.getInstance().initialize(
        new OpenSAMLSecurityDefaultsConfig(new SAML2IntSecurityConfiguration()),
        new OpenSAMLSecurityExtensionConfig());

    Assertions.assertEquals("true", System.getProperty(Base64Support.SANITIZE_WHITESPACE_PROPERTY_NAME));
    Assertions.assertTrue(Base64Support.sanitize);

    // Base64 values with line breaks, as in XML, can be decoded
    Assertions.assertArrayEquals(new byte[] { 1, 2, 3, 4, 5, 6 }, Base64Support.decode("AQID\nBAUG"));
  }

  @Test
  public void testSetParserPoolAfterInitialization() throws Exception {
    OpenSAMLInitializer.getInstance().initialize(
        new OpenSAMLSecurityDefaultsConfig(new SAML2IntSecurityConfiguration()),
        new OpenSAMLSecurityExtensionConfig());

    final ParserPool original = XMLObjectProviderRegistrySupport.getParserPool();
    try {
      final ParserPool pool = OpenSAMLInitializer.createDefaultParserPool();
      OpenSAMLInitializer.getInstance().setParserPool(pool);
      Assertions.assertSame(pool, XMLObjectProviderRegistrySupport.getParserPool());
    }
    finally {
      OpenSAMLInitializer.getInstance().setParserPool(original);
    }
  }

  private static void restoreProperty(final String name, final String value) {
    if (value == null) {
      System.clearProperty(name);
    }
    else {
      System.setProperty(name, value);
    }
  }

}
