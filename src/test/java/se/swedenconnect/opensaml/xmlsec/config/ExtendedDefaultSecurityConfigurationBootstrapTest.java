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

import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;

import org.apache.xml.security.signature.XMLSignature;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.opensaml.saml.security.SAMLMetadataKeyAgreementEncryptionConfiguration;
import org.opensaml.xmlsec.EncryptionConfiguration;
import org.opensaml.xmlsec.SignatureSigningConfiguration;
import org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap;
import org.opensaml.xmlsec.impl.BasicEncryptionConfiguration;
import org.opensaml.xmlsec.impl.BasicSignatureSigningConfiguration;
import org.opensaml.xmlsec.signature.support.SignatureConstants;

import se.swedenconnect.opensaml.OpenSAMLTestBase;

/**
 * Test cases for {@link ExtendedDefaultSecurityConfigurationBootstrap}.
 *
 * @author Martin Lindström (martin@idsec.se)
 */
public class ExtendedDefaultSecurityConfigurationBootstrapTest extends OpenSAMLTestBase {

  @Test
  void testSigningConfigurationOfOtherType() {
    final BasicSignatureSigningConfiguration original = new BasicSignatureSigningConfiguration();
    original.setSignatureAlgorithms(List.of(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256));
    original.setSignatureReferenceDigestMethods(List.of(SignatureConstants.ALGO_ID_DIGEST_SHA256));

    final BasicSignatureSigningConfiguration config =
        ExtendedDefaultSecurityConfigurationBootstrap.buildDefaultSignatureSigningConfiguration(
            proxy(SignatureSigningConfiguration.class, original));

    Assertions.assertNotSame(original, config);
    Assertions.assertEquals(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, config.getSignatureAlgorithms().get(0));
    Assertions.assertTrue(
        config.getSignatureAlgorithms().contains(XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256_MGF1));
    Assertions.assertEquals(original.getSignatureReferenceDigestMethods(),
        config.getSignatureReferenceDigestMethods());
  }

  @Test
  void testPatchEncryptionConfigurationOfOtherType() {
    final BasicEncryptionConfiguration original = DefaultSecurityConfigurationBootstrap.buildDefaultEncryptionConfiguration();

    final EncryptionConfiguration config = ExtendedDefaultSecurityConfigurationBootstrap.patchEncryptionConfiguration(
        proxy(EncryptionConfiguration.class, original), false);

    Assertions.assertInstanceOf(BasicEncryptionConfiguration.class, config);
    Assertions.assertEquals(original.getDataEncryptionAlgorithms(), config.getDataEncryptionAlgorithms());
    Assertions.assertEquals(SAMLMetadataKeyAgreementEncryptionConfiguration.KeyWrap.Always,
        ((SAMLMetadataKeyAgreementEncryptionConfiguration) config.getKeyAgreementConfigurations().get("EC"))
            .getMetadataUseKeyWrap());
  }

  @Test
  void testNoEcKeyAgreementIsNotPatched() {
    final BasicEncryptionConfiguration original = DefaultSecurityConfigurationBootstrap.buildDefaultEncryptionConfiguration();
    original.setKeyAgreementConfigurations(Map.of());

    Assertions.assertSame(original, ExtendedDefaultSecurityConfigurationBootstrap.patchEncryptionConfiguration(
        original, true));
  }

  /**
   * Creates an object implementing the given interface that is not an instance of the OpenSAML basic classes, and that
   * delegates all calls to the supplied object.
   */
  private static <T> T proxy(final Class<T> type, final T delegate) {
    return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type },
        (p, method, args) -> method.invoke(delegate, args)));
  }

}
