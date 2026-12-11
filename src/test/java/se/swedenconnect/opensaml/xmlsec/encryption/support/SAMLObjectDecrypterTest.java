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
package se.swedenconnect.opensaml.xmlsec.encryption.support;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.EncryptedAssertion;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.security.x509.X509Credential;
import org.opensaml.xmlsec.DecryptionParameters;
import org.opensaml.xmlsec.encryption.support.DecryptionException;
import org.opensaml.xmlsec.impl.BasicDecryptionConfiguration;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;

import se.swedenconnect.opensaml.OpenSAMLTestBase;

import java.util.List;

/**
 * Test cases for {@code SAMLObjectDecrypter}.
 *
 * @author Martin Lindström (martin@idsec.se)
 */
public class SAMLObjectDecrypterTest extends OpenSAMLTestBase {

  @Test
  public void test() throws Exception {
    final X509Credential credential = loadKeyStoreCredential(
        new ClassPathResource("sp-enc-cert.jks").getInputStream(), "secret", "eid", "secret");
    final SAMLObjectDecrypter decrypter = new SAMLObjectDecrypter(credential);

    final Resource r = new ClassPathResource("encrypted-20180428.xml");
    final Response response = (Response) XMLObjectSupport.unmarshallFromInputStream(
        XMLObjectProviderRegistrySupport.getParserPool(), r.getInputStream());

    final EncryptedAssertion encryptedAssertion = response.getEncryptedAssertions().get(0);

    final Assertion assertion = decrypter.decrypt(encryptedAssertion, Assertion.class);
    Assertions.assertNotNull(assertion);
    // System.out.println(SerializeSupport.prettyPrintXML(assertion.getDOM()));

    // The settings can not be changed after the first decryption
    Assertions.assertThrows(IllegalStateException.class, () -> decrypter.setPkcs11Workaround(true));
    Assertions.assertThrows(IllegalStateException.class, () -> decrypter.setPkcs11testMode(true));
    Assertions.assertThrows(IllegalStateException.class, () -> decrypter.setBlacklistedAlgorithms(List.of()));
    Assertions.assertThrows(IllegalStateException.class, () -> decrypter.setWhitelistedAlgorithms(List.of()));
  }

  @Test
  public void testP11workaround() throws Exception {
    final X509Credential credential = loadKeyStoreCredential(
        new ClassPathResource("sp-enc-cert.jks").getInputStream(), "secret", "eid", "secret");
    final SAMLObjectDecrypter decrypter = new SAMLObjectDecrypter(credential);
    decrypter.setPkcs11testMode(true);
    decrypter.setPkcs11Workaround(true);

    final Resource r = new ClassPathResource("encrypted-basic.xml");
    final Response response = (Response) XMLObjectSupport.unmarshallFromInputStream(
        XMLObjectProviderRegistrySupport.getParserPool(), r.getInputStream());

    final EncryptedAssertion encryptedAssertion = response.getEncryptedAssertions().get(0);

    final Assertion assertion = decrypter.decrypt(encryptedAssertion, Assertion.class);
    Assertions.assertNotNull(assertion);
    // System.out.println(SerializeSupport.prettyPrintXML(assertion.getDOM()));
  }

  @Test
  public void testConstructors() throws Exception {
    final X509Credential credential = loadKeyStoreCredential(
        new ClassPathResource("sp-enc-cert.jks").getInputStream(), "secret", "eid", "secret");
    final DecryptionParameters parameters = DecryptionUtils.createDecryptionParameters(credential);

    final BasicDecryptionConfiguration configuration = new BasicDecryptionConfiguration();
    configuration.setDataKeyInfoCredentialResolver(parameters.getDataKeyInfoCredentialResolver());
    configuration.setKEKKeyInfoCredentialResolver(parameters.getKEKKeyInfoCredentialResolver());
    configuration.setEncryptedKeyResolver(parameters.getEncryptedKeyResolver());
    configuration.setExcludedAlgorithms(parameters.getExcludedAlgorithms());
    configuration.setIncludedAlgorithms(parameters.getIncludedAlgorithms());

    for (final SAMLObjectDecrypter decrypter : List.of(new SAMLObjectDecrypter(parameters),
        new SAMLObjectDecrypter(configuration), new SAMLObjectDecrypter(List.of(credential)))) {
      Assertions.assertNotNull(decrypter.decrypt(getEncryptedAssertion("encrypted-20180428.xml"), Assertion.class));
    }
  }

  @Test
  public void testWrongDestinationClass() throws Exception {
    final X509Credential credential = loadKeyStoreCredential(
        new ClassPathResource("sp-enc-cert.jks").getInputStream(), "secret", "eid", "secret");
    final SAMLObjectDecrypter decrypter = new SAMLObjectDecrypter(credential);

    final DecryptionException e = Assertions.assertThrows(DecryptionException.class,
        () -> decrypter.decrypt(getEncryptedAssertion("encrypted-20180428.xml"), Response.class));
    Assertions.assertTrue(e.getMessage().contains("Response"), e.getMessage());
  }

  @Test
  public void testNoEncryptedData() throws Exception {
    final X509Credential credential = loadKeyStoreCredential(
        new ClassPathResource("sp-enc-cert.jks").getInputStream(), "secret", "eid", "secret");
    final SAMLObjectDecrypter decrypter = new SAMLObjectDecrypter(credential);

    final EncryptedAssertion encryptedAssertion =
        (EncryptedAssertion) XMLObjectSupport.buildXMLObject(EncryptedAssertion.DEFAULT_ELEMENT_NAME);
    Assertions.assertThrows(DecryptionException.class, () -> decrypter.decrypt(encryptedAssertion, Assertion.class));
  }

  private static EncryptedAssertion getEncryptedAssertion(final String resource) throws Exception {
    final Response response = (Response) XMLObjectSupport.unmarshallFromInputStream(
        XMLObjectProviderRegistrySupport.getParserPool(), new ClassPathResource(resource).getInputStream());
    return response.getEncryptedAssertions().get(0);
  }

}
