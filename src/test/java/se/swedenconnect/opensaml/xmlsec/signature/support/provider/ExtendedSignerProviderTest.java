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
package se.swedenconnect.opensaml.xmlsec.signature.support.provider;

import java.time.Instant;
import java.util.List;

import org.apache.xml.security.signature.XMLSignature;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.security.x509.X509Credential;
import org.opensaml.xmlsec.SecurityConfigurationSupport;
import org.opensaml.xmlsec.SignatureSigningParameters;
import org.opensaml.xmlsec.criterion.SignatureSigningConfigurationCriterion;
import org.opensaml.xmlsec.impl.BasicSignatureSigningConfiguration;
import org.opensaml.xmlsec.impl.BasicSignatureSigningParametersResolver;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureSupport;
import org.springframework.core.io.ClassPathResource;

import net.shibboleth.shared.resolver.CriteriaSet;
import se.swedenconnect.opensaml.OpenSAMLTestBase;
import se.swedenconnect.opensaml.xmlsec.RSAPSSSignatureTest;

/**
 * Test cases for {@link ExtendedSignerProvider} that call the provider directly.
 *
 * @author Martin Lindström (martin@idsec.se)
 */
public class ExtendedSignerProviderTest extends OpenSAMLTestBase {

  /** The system property that disables the provider. */
  private static final String DISABLED_PROPERTY =
      "se.swedenconnect.opensaml.xmlsec.signature.support.provider.ExtendedSignerProvider.disabled";

  @Test
  void testDisabled() throws Exception {
    final ExtendedSignerProvider provider;
    System.setProperty(DISABLED_PROPERTY, "true");
    try {
      provider = new ExtendedSignerProvider();
    }
    finally {
      System.clearProperty(DISABLED_PROPERTY);
    }
    this.signAndValidate(provider);
  }

  @Test
  void testSoftwareKeyIsNotHandled() throws Exception {
    // Without test mode, an RSA-PSS signature with a software key is passed on to OpenSAML's provider
    this.signAndValidate(new ExtendedSignerProvider());
  }

  /**
   * Signs an {@link AuthnRequest} using RSA-PSS with the supplied provider, and validates the signature.
   *
   * @param provider the provider to use
   * @throws Exception for errors
   */
  private void signAndValidate(final ExtendedSignerProvider provider) throws Exception {
    final X509Credential rsaCredential = OpenSAMLTestBase.loadKeyStoreCredential(
        new ClassPathResource("rsakey.jks").getInputStream(), "Test1234", "key1", "Test1234");

    final AuthnRequest authnRequest =
        (AuthnRequest) XMLObjectSupport.buildXMLObject(AuthnRequest.DEFAULT_ELEMENT_NAME);
    authnRequest.setID("_BmPDpaRGHfHCsqRdeoTHVnsPhNvr3ulQdUoXGgnV");
    authnRequest.setIssueInstant(Instant.now());
    final Issuer issuer = (Issuer) XMLObjectSupport.buildXMLObject(Issuer.DEFAULT_ELEMENT_NAME);
    issuer.setValue("http://www.fake.issuer.com");
    authnRequest.setIssuer(issuer);

    final BasicSignatureSigningConfiguration signingConfiguration = new BasicSignatureSigningConfiguration();
    signingConfiguration.setSigningCredentials(List.of(rsaCredential));
    signingConfiguration.setSignatureAlgorithms(List.of(XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA256_MGF1));
    final SignatureSigningParameters parameters = new BasicSignatureSigningParametersResolver().resolveSingle(
        new CriteriaSet(new SignatureSigningConfigurationCriterion(signingConfiguration,
            SecurityConfigurationSupport.getGlobalSignatureSigningConfiguration())));

    final Signature signature = (Signature) XMLObjectSupport.buildXMLObject(Signature.DEFAULT_ELEMENT_NAME);
    SignatureSupport.prepareSignatureParams(signature, parameters);
    authnRequest.setSignature(signature);
    XMLObjectSupport.marshall(authnRequest);

    provider.signObject(signature);

    RSAPSSSignatureTest.validate(authnRequest, rsaCredential.getEntityCertificate());
  }

}
