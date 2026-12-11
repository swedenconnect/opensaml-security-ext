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

import java.security.Security;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.xmlsec.EncryptionConfiguration;
import org.opensaml.xmlsec.SecurityConfigurationSupport;
import org.opensaml.xmlsec.SignatureSigningConfiguration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import se.swedenconnect.opensaml.xmlsec.config.ExtendedDefaultSecurityConfigurationBootstrap;

/**
 * Configuration that extends OpenSAML's signature support with RSA-PSS algorithms, makes EC key agreement always use
 * key wrap, and installs the Bouncy Castle crypto provider if it is not already installed.
 *
 * @author Martin Lindström (martin@idsec.se)
 * @author Stefan Santesson (stefan@idsec.se)
 */
public class OpenSAMLSecurityExtensionConfig implements OpenSAMLInitializerConfig {

  /** Logger instance. */
  private static final Logger log = LoggerFactory.getLogger(OpenSAMLSecurityExtensionConfig.class);

  /** {@inheritDoc} */
  @Override
  public String getName() {
    return "opensaml-security-extension";
  }

  /**
   * The ECDH support requires that the Bouncy Castle crypto provider is installed. This method ensures this.
   */
  @Override
  public void preInitialize() throws Exception {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
      log.info("{}: Crypto provider '{}' is not installed, installing it ...",
          this.getName(), BouncyCastleProvider.PROVIDER_NAME);

      Security.addProvider(new BouncyCastleProvider());

      log.info("{}: Crypto provider '{}' was installed",
          this.getName(), BouncyCastleProvider.PROVIDER_NAME);
    }
  }

  /**
   * We don't know if a {@link OpenSAMLSecurityDefaultsConfig} object is sent to the initializer. Therefore, we always
   * make sure that we extend OpenSAML's signature configuration with support for the RSA-PSS signing algorithms, and
   * that the encryption configuration always uses key wrap for EC key agreement.
   */
  @Override
  public void postInitialize() throws Exception {

    final SignatureSigningConfiguration signingConfiguration =
        ExtendedDefaultSecurityConfigurationBootstrap.buildDefaultSignatureSigningConfiguration(
            SecurityConfigurationSupport.getGlobalSignatureSigningConfiguration());
    ConfigurationService.register(SignatureSigningConfiguration.class, signingConfiguration);

    final EncryptionConfiguration encryptionConfiguration =
        SecurityConfigurationSupport.getGlobalEncryptionConfiguration();
    if (encryptionConfiguration != null) {
      ConfigurationService.register(EncryptionConfiguration.class,
          ExtendedDefaultSecurityConfigurationBootstrap.patchEncryptionConfiguration(encryptionConfiguration, false));
    }
  }

}
