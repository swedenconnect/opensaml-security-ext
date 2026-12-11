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

import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.saml.security.SAMLMetadataKeyAgreementEncryptionConfiguration;
import org.opensaml.xmlsec.EncryptionConfiguration;
import org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap;
import org.opensaml.xmlsec.encryption.support.KeyAgreementEncryptionConfiguration;
import org.opensaml.xmlsec.impl.BasicEncryptionConfiguration;

import se.swedenconnect.opensaml.OpenSAMLSecurityExtensionConfig;
import se.swedenconnect.opensaml.OpenSAMLTestBase;

/**
 * Test cases for the patching of encryption configurations so that EC key agreement always uses key wrap.
 *
 * @author Martin Lindström (martin@idsec.se)
 */
public class EncryptionConfigurationPatchTest extends OpenSAMLTestBase {

  @Test
  void testCopyDoesNotModifyOriginal() {
    final SAMLMetadataKeyAgreementEncryptionConfiguration ecConf =
        new SAMLMetadataKeyAgreementEncryptionConfiguration();
    ecConf.setMetadataUseKeyWrap(SAMLMetadataKeyAgreementEncryptionConfiguration.KeyWrap.Default);
    final BasicEncryptionConfiguration config =
        DefaultSecurityConfigurationBootstrap.buildDefaultEncryptionConfiguration();
    final Map<String, KeyAgreementEncryptionConfiguration> keyAgreementConfigurations =
        new HashMap<>(config.getKeyAgreementConfigurations());
    keyAgreementConfigurations.put("EC", ecConf);
    config.setKeyAgreementConfigurations(keyAgreementConfigurations);

    final EncryptionConfiguration patched =
        ExtendedDefaultSecurityConfigurationBootstrap.patchEncryptionConfiguration(config, true);

    Assertions.assertNotSame(config, patched);
    assertKeyWrapAlways(patched);
    Assertions.assertSame(ecConf, config.getKeyAgreementConfigurations().get("EC"));
    Assertions.assertEquals(SAMLMetadataKeyAgreementEncryptionConfiguration.KeyWrap.Default,
        ecConf.getMetadataUseKeyWrap());
  }

  @Test
  void testProfileConfigurationIsPatched() {
    final AbstractSecurityConfiguration securityConfiguration = new AbstractSecurityConfiguration() {

      @Override
      public String getProfileName() {
        return "test";
      }

      @Override
      protected EncryptionConfiguration createDefaultEncryptionConfiguration() {
        return DefaultSecurityConfigurationBootstrap.buildDefaultEncryptionConfiguration();
      }
    };

    // This is the object that is registered by initOpenSAML ...
    assertKeyWrapAlways(securityConfiguration.getDefaultEncryptionConfiguration());
    assertKeyWrapAlways(securityConfiguration.getEncryptionConfiguration());
  }

  @Test
  void testFallbackIsPatchedWithoutModifyingInstalledConfiguration() {
    final EncryptionConfiguration installed = ConfigurationService.get(EncryptionConfiguration.class);
    try {
      final EncryptionConfiguration unpatched =
          DefaultSecurityConfigurationBootstrap.buildDefaultEncryptionConfiguration();
      final KeyAgreementEncryptionConfiguration ecConf = unpatched.getKeyAgreementConfigurations().get("EC");
      ConfigurationService.register(EncryptionConfiguration.class, unpatched);

      final AbstractSecurityConfiguration securityConfiguration = new AbstractSecurityConfiguration() {

        @Override
        public String getProfileName() {
          return "test";
        }
      };

      assertKeyWrapAlways(securityConfiguration.getEncryptionConfiguration());
      Assertions.assertSame(unpatched, ConfigurationService.get(EncryptionConfiguration.class));
      Assertions.assertSame(ecConf, unpatched.getKeyAgreementConfigurations().get("EC"));
    }
    finally {
      ConfigurationService.register(EncryptionConfiguration.class, installed);
    }
  }

  @Test
  void testExtensionConfigPatchesGlobalConfiguration() throws Exception {
    final EncryptionConfiguration installed = ConfigurationService.get(EncryptionConfiguration.class);
    try {
      ConfigurationService.register(EncryptionConfiguration.class,
          DefaultSecurityConfigurationBootstrap.buildDefaultEncryptionConfiguration());

      new OpenSAMLSecurityExtensionConfig().postInitialize();

      assertKeyWrapAlways(ConfigurationService.get(EncryptionConfiguration.class));
    }
    finally {
      ConfigurationService.register(EncryptionConfiguration.class, installed);
    }
  }

  private static void assertKeyWrapAlways(final EncryptionConfiguration config) {
    final KeyAgreementEncryptionConfiguration ecConf = config.getKeyAgreementConfigurations().get("EC");
    Assertions.assertInstanceOf(SAMLMetadataKeyAgreementEncryptionConfiguration.class, ecConf);
    Assertions.assertEquals(SAMLMetadataKeyAgreementEncryptionConfiguration.KeyWrap.Always,
        ((SAMLMetadataKeyAgreementEncryptionConfiguration) ecConf).getMetadataUseKeyWrap());
  }

}
