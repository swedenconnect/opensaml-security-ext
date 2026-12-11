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
package se.swedenconnect.opensaml.xmlsec.algorithm;

import java.security.KeyPair;
import java.security.KeyPairGenerator;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

/**
 * Test cases for {@link ExtendedAlgorithmSupport}.
 *
 * @author Martin Lindström (martin@idsec.se)
 */
public class ExtendedAlgorithmSupportTest {

  @Test
  void testIsPkcs11RsaPrivateKeyForOtherKeys() throws Exception {
    // A Sun PKCS#11 key can not be created without an HSM, so we only test keys that should not match.
    Assertions.assertFalse(ExtendedAlgorithmSupport.isPkcs11RsaPrivateKey(null));

    final KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance("RSA");
    rsaGenerator.initialize(2048);
    final KeyPair rsaKeyPair = rsaGenerator.generateKeyPair();
    Assertions.assertFalse(ExtendedAlgorithmSupport.isPkcs11RsaPrivateKey(rsaKeyPair.getPrivate()));
    Assertions.assertFalse(ExtendedAlgorithmSupport.isPkcs11RsaPrivateKey(rsaKeyPair.getPublic()));

    final KeyPairGenerator ecGenerator = KeyPairGenerator.getInstance("EC");
    ecGenerator.initialize(256);
    Assertions.assertFalse(ExtendedAlgorithmSupport.isPkcs11RsaPrivateKey(ecGenerator.generateKeyPair().getPrivate()));
  }

}
