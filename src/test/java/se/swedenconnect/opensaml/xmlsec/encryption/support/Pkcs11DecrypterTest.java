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

import net.shibboleth.shared.resolver.CriteriaSet;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.security.credential.UsageType;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.security.x509.X509Credential;
import org.opensaml.xmlsec.DecryptionParameters;
import org.opensaml.xmlsec.EncryptionParameters;
import org.opensaml.xmlsec.EncryptionParametersResolver;
import org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap;
import org.opensaml.xmlsec.criterion.EncryptionConfigurationCriterion;
import org.opensaml.xmlsec.encryption.EncryptedData;
import org.opensaml.xmlsec.encryption.support.DataEncryptionParameters;
import org.opensaml.xmlsec.encryption.support.EncryptionConstants;
import org.opensaml.xmlsec.encryption.support.KeyEncryptionParameters;
import org.opensaml.xmlsec.encryption.support.RSAOAEPParameters;
import org.opensaml.xmlsec.impl.BasicEncryptionConfiguration;
import org.opensaml.xmlsec.impl.BasicEncryptionParametersResolver;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.springframework.core.io.ClassPathResource;
import se.swedenconnect.opensaml.OpenSAMLTestBase;
import se.swedenconnect.opensaml.xmlsec.config.SAML2IntSecurityConfiguration;

import java.security.Key;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.List;

/**
 * Test cases for Pkcs11Decrypter.
 *
 * @author Martin Lindström (martin@idsec.se)
 * @author Stefan Santesson (stefan@idsec.se)
 */
public class Pkcs11DecrypterTest extends OpenSAMLTestBase {

  /** The value that we encrypt. */
  private final static String VALUE = "https://www.idsec.se";

  @Test
  public void testDecrypt() throws Exception {

    // Create the XML object that should be encrypted.
    final Issuer encryptedObject = (Issuer) XMLObjectSupport.buildXMLObject(Issuer.DEFAULT_ELEMENT_NAME);
    encryptedObject.setValue(VALUE);

    // Load credentials ...
    //
    final X509Credential rsaCredential = OpenSAMLTestBase.loadKeyStoreCredential(
        new ClassPathResource("rsakey.jks").getInputStream(), "Test1234", "key1", "Test1234");
    final X509Credential rsaPeerCredential = new BasicX509Credential(rsaCredential.getEntityCertificate());
    ((BasicX509Credential) rsaPeerCredential).setUsageType(UsageType.ENCRYPTION);

    final BasicEncryptionConfiguration config =
        DefaultSecurityConfigurationBootstrap.buildDefaultEncryptionConfiguration();
    config.setKeyTransportEncryptionCredentials(Arrays.asList(rsaPeerCredential));

    final EncryptionConfigurationCriterion criterion = new EncryptionConfigurationCriterion(config);

    final EncryptionParametersResolver resolver = new BasicEncryptionParametersResolver();
    final EncryptionParameters params = resolver.resolveSingle(new CriteriaSet(criterion));

    // Verify that RSA OAEP will used
    Assertions.assertEquals(EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP,
        params.getKeyTransportEncryptionAlgorithm());

    final org.opensaml.xmlsec.encryption.support.Encrypter encrypter =
        new org.opensaml.xmlsec.encryption.support.Encrypter();

    final EncryptedData encryptedData = encrypter.encryptElement(encryptedObject,
        new DataEncryptionParameters(params), new KeyEncryptionParameters(params, "recipient"));

    // OK, let's decrypt ...
    //
    final Pkcs11Decrypter decrypter =
        new Pkcs11Decrypter(DecryptionUtils.createDecryptionParameters(rsaCredential));
    decrypter.setRootInNewDocument(true);
    decrypter.setTestMode(true);

    final Issuer decryptedObject = (Issuer) decrypter.decryptData(encryptedData);
    System.out.println(OpenSAMLTestBase.toString(decryptedObject));

    Assertions.assertEquals(VALUE, decryptedObject.getValue(),
        String.format("Expected '%s' as decrypted message", VALUE));
  }

  @Test
  public void testDecryptWithNewOaepAndSha256() throws Exception {
    this.decryptWithNewOaep(EncryptionConstants.ALGO_ID_MGF1_SHA1);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      EncryptionConstants.ALGO_ID_MGF1_SHA224,
      EncryptionConstants.ALGO_ID_MGF1_SHA256,
      EncryptionConstants.ALGO_ID_MGF1_SHA384,
      EncryptionConstants.ALGO_ID_MGF1_SHA512 })
  public void testDecryptWithNewOaepAndMgf(final String mgfAlgorithm) throws Exception {
    this.decryptWithNewOaep(mgfAlgorithm);
  }

  /**
   * Encrypts with RSA-OAEP (xmlenc11), SHA-256 as digest and the given MGF1 algorithm, and decrypts using the
   * PKCS#11 workaround.
   *
   * @param mgfAlgorithm the MGF algorithm URI
   * @throws Exception for errors
   */
  private void decryptWithNewOaep(final String mgfAlgorithm) throws Exception {

    // Create the XML object that should be encrypted.
    final Issuer encryptedObject = (Issuer) XMLObjectSupport.buildXMLObject(Issuer.DEFAULT_ELEMENT_NAME);
    encryptedObject.setValue(VALUE);

    // Load credentials ...
    //
    final X509Credential rsaCredential = OpenSAMLTestBase.loadKeyStoreCredential(
        new ClassPathResource("rsakey.jks").getInputStream(), "Test1234", "key1", "Test1234");
    final BasicX509Credential rsaPeerCredential = new BasicX509Credential(rsaCredential.getEntityCertificate());
    rsaPeerCredential.setUsageType(UsageType.ENCRYPTION);

    final SAML2IntSecurityConfiguration securityConfiguration = new SAML2IntSecurityConfiguration();
    final BasicEncryptionConfiguration config = (BasicEncryptionConfiguration) securityConfiguration.getEncryptionConfiguration();
//        DefaultSecurityConfigurationBootstrap.buildDefaultEncryptionConfiguration();
    config.setKeyTransportEncryptionCredentials(List.of(rsaPeerCredential));

    final EncryptionConfigurationCriterion criterion = new EncryptionConfigurationCriterion(config);

    final EncryptionParametersResolver resolver = new BasicEncryptionParametersResolver();
    final EncryptionParameters params = resolver.resolveSingle(new CriteriaSet(criterion));

    params.setKeyTransportEncryptionAlgorithm(EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP11);
    final RSAOAEPParameters rsaoaepParameters = new RSAOAEPParameters(
        SignatureConstants.ALGO_ID_DIGEST_SHA256,
        mgfAlgorithm,
        null);
    params.setRSAOAEPParameters(rsaoaepParameters);

    Assertions.assertEquals(EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP11,
        params.getKeyTransportEncryptionAlgorithm());

    final org.opensaml.xmlsec.encryption.support.Encrypter encrypter =
        new org.opensaml.xmlsec.encryption.support.Encrypter();

    final EncryptedData encryptedData = encrypter.encryptElement(encryptedObject,
        new DataEncryptionParameters(params), new KeyEncryptionParameters(params, "recipient"));

    // OK, let's decrypt ...
    //
    final Pkcs11Decrypter decrypter =
        new Pkcs11Decrypter(DecryptionUtils.createDecryptionParameters(rsaCredential));
    decrypter.setRootInNewDocument(true);
    decrypter.setTestMode(true);

    final Issuer decryptedObject = (Issuer) decrypter.decryptData(encryptedData);
    System.out.println(OpenSAMLTestBase.toString(decryptedObject));

    Assertions.assertEquals(VALUE, decryptedObject.getValue(),
        String.format("Expected '%s' as decrypted message", VALUE));
  }

  @Test
  public void testRsa15KeyNotHandledAsOaep() throws Exception {

    // Create the XML object that should be encrypted.
    final Issuer encryptedObject = (Issuer) XMLObjectSupport.buildXMLObject(Issuer.DEFAULT_ELEMENT_NAME);
    encryptedObject.setValue(VALUE);

    // Load credentials ...
    //
    final X509Credential rsaCredential = OpenSAMLTestBase.loadKeyStoreCredential(
        new ClassPathResource("rsakey.jks").getInputStream(), "Test1234", "key1", "Test1234");
    final BasicX509Credential rsaPeerCredential = new BasicX509Credential(rsaCredential.getEntityCertificate());
    rsaPeerCredential.setUsageType(UsageType.ENCRYPTION);

    // RSA 1.5 is black-listed in the default OpenSAML config, so we allow it.
    final BasicEncryptionConfiguration config =
        DefaultSecurityConfigurationBootstrap.buildDefaultEncryptionConfiguration();
    config.setExcludedAlgorithms(List.of());
    config.setKeyTransportEncryptionAlgorithms(List.of(EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSA15));
    config.setKeyTransportEncryptionCredentials(List.of(rsaPeerCredential));

    final EncryptionParametersResolver resolver = new BasicEncryptionParametersResolver();
    final EncryptionParameters params =
        resolver.resolveSingle(new CriteriaSet(new EncryptionConfigurationCriterion(config)));

    Assertions.assertEquals(EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSA15,
        params.getKeyTransportEncryptionAlgorithm());

    final EncryptedData encryptedData = new org.opensaml.xmlsec.encryption.support.Encrypter().encryptElement(
        encryptedObject, new DataEncryptionParameters(params), new KeyEncryptionParameters(params, "recipient"));

    final DecryptionParameters decryptionParameters = DecryptionUtils.createDecryptionParameters(rsaCredential);
    decryptionParameters.setExcludedAlgorithms(List.of());
    final Pkcs11Decrypter decrypter = new Pkcs11Decrypter(decryptionParameters);
    decrypter.setTestMode(true);

    // The workaround is only for RSA-OAEP. An RSA 1.5 encrypted key must be decrypted the normal way.
    final Key key = decrypter.decryptKey(encryptedData.getKeyInfo().getEncryptedKeys().get(0),
        encryptedData.getEncryptionMethod().getAlgorithm(), rsaCredential.getPrivateKey(),
        ((RSAPublicKey) rsaCredential.getPublicKey()).getModulus().bitLength());

    Assertions.assertEquals("AES", key.getAlgorithm());
  }

}
