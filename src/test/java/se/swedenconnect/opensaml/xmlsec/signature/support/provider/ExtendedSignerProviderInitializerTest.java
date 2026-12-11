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

import java.io.IOException;
import java.net.URL;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.ServiceLoader;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.opensaml.xmlsec.signature.support.SignerProvider;
import org.opensaml.xmlsec.signature.support.impl.provider.ApacheSantuarioSignerProviderImpl;

/**
 * Test cases for {@link ExtendedSignerProviderInitializer}.
 *
 * @author Martin Lindström (martin@idsec.se)
 */
public class ExtendedSignerProviderInitializerTest {

  /** The location of this library's classes. */
  private static final URL LOCATION = ExtendedSignerProvider.class.getProtectionDomain().getCodeSource().getLocation();

  @Test
  void testOtherProviderFirstOnClasspath() {
    // Make sure that the test setup really puts OpenSAML's provider first ...
    Assertions.assertEquals(ApacheSantuarioSignerProviderImpl.class, getFirstProvider(new OwnLocationLastClassLoader()));
  }

  @Test
  void testExtendedSignerProviderFound() throws IOException {
    try (final ExtendedSignerProviderInitializer.ProviderFirstClassLoader loader =
        new ExtendedSignerProviderInitializer.ProviderFirstClassLoader(LOCATION, new OwnLocationLastClassLoader())) {
      Assertions.assertEquals(ExtendedSignerProvider.class, getFirstProvider(loader));
    }
  }

  @Test
  void testParentResourcesIncluded() throws IOException {
    try (final ExtendedSignerProviderInitializer.ProviderFirstClassLoader loader =
        new ExtendedSignerProviderInitializer.ProviderFirstClassLoader(LOCATION, new OwnLocationLastClassLoader())) {

      final String name = "META-INF/services/" + SignerProvider.class.getName();
      final List<URL> urls = Collections.list(loader.getResources(name));
      final List<URL> parentUrls = Collections.list(new OwnLocationLastClassLoader().getResources(name));

      Assertions.assertEquals(parentUrls.size(), urls.size());
      Assertions.assertTrue(urls.get(0).toExternalForm().startsWith(LOCATION.toExternalForm()));
      Assertions.assertTrue(urls.stream().anyMatch(u -> !u.toExternalForm().startsWith(LOCATION.toExternalForm())));
    }
  }

  @Test
  void testInitRestoresContextClassLoader() throws Exception {
    final ClassLoader original = Thread.currentThread().getContextClassLoader();
    new ExtendedSignerProviderInitializer().init();
    Assertions.assertSame(original, Thread.currentThread().getContextClassLoader());
  }

  private static Class<?> getFirstProvider(final ClassLoader loader) {
    return ServiceLoader.load(SignerProvider.class, loader).stream()
        .findFirst()
        .map(ServiceLoader.Provider::type)
        .orElse(null);
  }

  /**
   * Simulates a classpath where this library comes after OpenSAML, by returning the resources from this library's
   * location last.
   */
  private static class OwnLocationLastClassLoader extends ClassLoader {

    OwnLocationLastClassLoader() {
      super(ExtendedSignerProviderInitializerTest.class.getClassLoader());
    }

    @Override
    public Enumeration<URL> getResources(final String name) throws IOException {
      final List<URL> own = new ArrayList<>();
      final List<URL> other = new ArrayList<>();
      for (final URL url : Collections.list(super.getResources(name))) {
        if (url.toExternalForm().startsWith(LOCATION.toExternalForm())) {
          own.add(url);
        }
        else {
          other.add(url);
        }
      }
      other.addAll(own);
      return Collections.enumeration(other);
    }
  }

}
