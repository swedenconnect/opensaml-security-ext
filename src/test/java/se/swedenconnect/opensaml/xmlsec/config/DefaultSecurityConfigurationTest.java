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
package se.swedenconnect.opensaml.xmlsec.config;

import org.apache.xml.security.signature.XMLSignature;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.saml.security.SAMLMetadataKeyAgreementEncryptionConfiguration;
import org.opensaml.xmlsec.DecryptionConfiguration;
import org.opensaml.xmlsec.EncryptionConfiguration;
import org.opensaml.xmlsec.SignatureSigningConfiguration;
import org.opensaml.xmlsec.SignatureValidationConfiguration;
import org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap;

import se.swedenconnect.opensaml.OpenSAMLTestBase;

/**
 * Test cases for {@link DefaultSecurityConfiguration} and the fallbacks of {@link AbstractSecurityConfiguration}.
 *
 * @author Martin Lindström (martin@idsec.se)
 */
public class DefaultSecurityConfigurationTest extends OpenSAMLTestBase {

  @Test
  void testDefaultConfiguration() {
    final DefaultSecurityConfiguration config = new DefaultSecurityConfiguration();
    Assertions.assertEquals("opensaml-extensions-default", config.getProfileName());

    Assertions.assertTrue(config.getSignatureSigningConfiguration().getSignatureAlgorithms()
        .contains(XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256_MGF1));
    assertKeyWrapAlways(config.getEncryptionConfiguration());

    // The same objects are returned every time
    Assertions.assertSame(config.getEncryptionConfiguration(), config.getEncryptionConfiguration());
    Assertions.assertSame(config.getSignatureSigningConfiguration(), config.getSignatureSigningConfiguration());

    // No profile specific settings, the installed OpenSAML configurations are used
    Assertions.assertSame(ConfigurationService.get(DecryptionConfiguration.class),
        config.getDecryptionConfiguration());
    Assertions.assertSame(ConfigurationService.get(SignatureValidationConfiguration.class),
        config.getSignatureValidationConfiguration());
  }

  @Test
  void testNoProfileSettingsUsesInstalledConfiguration() {
    final AbstractSecurityConfiguration config = new EmptySecurityConfiguration();

    Assertions.assertSame(ConfigurationService.get(SignatureSigningConfiguration.class),
        config.getSignatureSigningConfiguration());
    Assertions.assertSame(ConfigurationService.get(DecryptionConfiguration.class),
        config.getDecryptionConfiguration());
    Assertions.assertSame(ConfigurationService.get(SignatureValidationConfiguration.class),
        config.getSignatureValidationConfiguration());
    assertKeyWrapAlways(config.getEncryptionConfiguration());
  }

  @Test
  void testNoInstalledConfiguration() {
    final EncryptionConfiguration encryption = ConfigurationService.deregister(EncryptionConfiguration.class);
    final DecryptionConfiguration decryption = ConfigurationService.deregister(DecryptionConfiguration.class);
    final SignatureSigningConfiguration signing = ConfigurationService.deregister(SignatureSigningConfiguration.class);
    final SignatureValidationConfiguration validation =
        ConfigurationService.deregister(SignatureValidationConfiguration.class);
    try {
      final AbstractSecurityConfiguration config = new EmptySecurityConfiguration();

      assertKeyWrapAlways(config.getEncryptionConfiguration());
      Assertions.assertNotNull(config.getDecryptionConfiguration());
      Assertions.assertNotNull(config.getSignatureSigningConfiguration());
      Assertions.assertNotNull(config.getSignatureValidationConfiguration());
    }
    finally {
      ConfigurationService.register(EncryptionConfiguration.class, encryption);
      ConfigurationService.register(DecryptionConfiguration.class, decryption);
      ConfigurationService.register(SignatureSigningConfiguration.class, signing);
      ConfigurationService.register(SignatureValidationConfiguration.class, validation);
    }
  }

  @Test
  void testInitOpenSAMLRegistersProfileConfigurations() throws Exception {
    final EncryptionConfiguration encryption = ConfigurationService.get(EncryptionConfiguration.class);
    final DecryptionConfiguration decryption = ConfigurationService.get(DecryptionConfiguration.class);
    final SignatureSigningConfiguration signing = ConfigurationService.get(SignatureSigningConfiguration.class);
    final SignatureValidationConfiguration validation =
        ConfigurationService.get(SignatureValidationConfiguration.class);
    try {
      final AbstractSecurityConfiguration config = new DefaultSecurityConfiguration() {

        @Override
        protected DecryptionConfiguration createDefaultDecryptionConfiguration() {
          return DefaultSecurityConfigurationBootstrap.buildDefaultDecryptionConfiguration();
        }

        @Override
        protected SignatureValidationConfiguration createDefaultSignatureValidationConfiguration() {
          return DefaultSecurityConfigurationBootstrap.buildDefaultSignatureValidationConfiguration();
        }
      };
      config.initOpenSAML();

      Assertions.assertSame(config.getEncryptionConfiguration(),
          ConfigurationService.get(EncryptionConfiguration.class));
      Assertions.assertSame(config.getDecryptionConfiguration(),
          ConfigurationService.get(DecryptionConfiguration.class));
      Assertions.assertSame(config.getSignatureSigningConfiguration(),
          ConfigurationService.get(SignatureSigningConfiguration.class));
      Assertions.assertSame(config.getSignatureValidationConfiguration(),
          ConfigurationService.get(SignatureValidationConfiguration.class));
    }
    finally {
      ConfigurationService.register(EncryptionConfiguration.class, encryption);
      ConfigurationService.register(DecryptionConfiguration.class, decryption);
      ConfigurationService.register(SignatureSigningConfiguration.class, signing);
      ConfigurationService.register(SignatureValidationConfiguration.class, validation);
    }
  }

  private static void assertKeyWrapAlways(final EncryptionConfiguration config) {
    final SAMLMetadataKeyAgreementEncryptionConfiguration ec =
        (SAMLMetadataKeyAgreementEncryptionConfiguration) config.getKeyAgreementConfigurations().get("EC");
    Assertions.assertEquals(SAMLMetadataKeyAgreementEncryptionConfiguration.KeyWrap.Always,
        ec.getMetadataUseKeyWrap());
  }

  /**
   * A security configuration without any profile specific settings.
   */
  private static class EmptySecurityConfiguration extends AbstractSecurityConfiguration {

    @Override
    public String getProfileName() {
      return "empty";
    }
  }

}
