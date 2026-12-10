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
import java.net.URLClassLoader;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;

import net.shibboleth.shared.logic.ConstraintViolationException;
import org.opensaml.core.config.InitializationException;
import org.opensaml.core.config.Initializer;
import org.opensaml.xmlsec.signature.support.SignatureException;
import org.opensaml.xmlsec.signature.support.Signer;
import org.opensaml.xmlsec.signature.support.SignerProvider;
import org.opensaml.xmlsec.signature.support.impl.provider.ApacheSantuarioSignerProviderImpl;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * OpenSAML uses the Java service loader to load the {@link SignerProvider} that should be used. Any number of providers
 * may be on the classpath and if we want to have a particular one loaded (and cached) by the {@link Signer} class we
 * have to make sure that this one is before any other provider on the classpath. So, not an ideal case, but not a
 * problem since the only provider used in a default setup is {@link ApacheSantuarioSignerProviderImpl}. But since we
 * extend this class with workraounds for RSAPSS, we want to make sure that our {@link ExtendedSignerProvider} is loaded
 * before the default provider, no matter how the classpath looks.
 *
 * @author Martin Lindström (martin@idsec.se)
 * @author Stefan Santesson (stefan@idsec.se)
 */
public class ExtendedSignerProviderInitializer implements Initializer {

  /** Logger. */
  private static final Logger log = LoggerFactory.getLogger(ExtendedSignerProviderInitializer.class);

  /**
   * The {@link Signer} class has a static signer provider cached. This provider is set the first time the
   * {@link Signer#signObject(org.opensaml.xmlsec.signature.Signature)} method is called. So what we want to do is to
   * modify the classpath so that the resource that holds our extended signer provider is always found first. Once, that
   * is done, we invoke the {@code signObject} method which will set the cached provider to our implementation.
   */
  @Override
  public synchronized void init() throws InitializationException {

    log.debug("Setting up {} as system signer provider ...", ExtendedSignerProvider.class.getSimpleName());

    // First get the URL to the resource that holds our extended signer provider.
    //
    final URL jarPath;
    try {
      jarPath = ExtendedSignerProvider.class.getProtectionDomain().getCodeSource().getLocation();
      log.debug("Will load extended signer provider from {}", jarPath.toExternalForm());
    }
    catch (final SecurityException | NullPointerException e) {
      log.error("Failed to get path to extended signer provider", e);
      log.warn("Can not guarantee that {} will be used", ExtendedSignerProvider.class.getSimpleName());
      return;
    }

    // Install our own custom class loader and invoke signObject to get the caching done.
    //
    ClassLoader defaultLoader = null;
    try {
      defaultLoader = Thread.currentThread().getContextClassLoader();

      final URLClassLoader customLoader = new ProviderFirstClassLoader(jarPath,
          defaultLoader != null ? defaultLoader : ClassLoader.getSystemClassLoader());

      Thread.currentThread().setContextClassLoader(customLoader);

      try {
        Signer.signObject(null);
      }
      catch (final ConstraintViolationException | NullPointerException | SignatureException expected) {
        // We expect ConstraintViolationException ...
      }

      final String provider = getFirstSignerProvider(customLoader);
      if (ExtendedSignerProvider.class.getName().equals(provider)) {
        log.info("{} has now been cached as the signer provider used by the {} class",
            ExtendedSignerProvider.class.getName(), Signer.class.getName());
      }
      else {
        log.warn("{} could not be installed as the signer provider used by the {} class, {} will be used - "
                + "RSA-PSS signing with PKCS#11 keys will not work",
            ExtendedSignerProvider.class.getName(), Signer.class.getName(), provider);
      }
    }
    catch (final SecurityException e) {
      log.error("Failed to modify classpath for installation of extended signer provider", e);
      log.warn("Can not guarantee that {} will be used", ExtendedSignerProvider.class.getSimpleName());
    }
    finally {
      if (defaultLoader != null) {
        try {
          Thread.currentThread().setContextClassLoader(defaultLoader);
        }
        catch (final SecurityException ignored) {
        }
      }
    }
  }

  /**
   * Returns the class name of the {@link SignerProvider} that {@link Signer} picks when the supplied class loader is
   * the context class loader, that is, the first provider found by the service loader.
   *
   * @param loader the class loader
   * @return the class name of the first provider, or {@code null} if no provider is found
   */
  private static String getFirstSignerProvider(final ClassLoader loader) {
    try {
      return ServiceLoader.load(SignerProvider.class, loader).stream()
          .findFirst()
          .map(p -> p.type().getName())
          .orElse(null);
    }
    catch (final ServiceConfigurationError e) {
      log.debug("Failed to list signer providers", e);
      return null;
    }
  }

  /**
   * A class loader that returns this library's service file for {@link SignerProvider} before the service files found
   * by the parent class loader. This makes {@link ServiceLoader}, and thereby {@link Signer}, find
   * {@link ExtendedSignerProvider} first, no matter the order of the classpath. All other resources and classes are
   * loaded as usual.
   */
  static final class ProviderFirstClassLoader extends URLClassLoader {

    /** The name of the service file for {@link SignerProvider}. */
    private static final String SERVICE_FILE = "META-INF/services/" + SignerProvider.class.getName();

    /**
     * Constructor.
     *
     * @param jarPath the location of this library (JAR file or classes directory)
     * @param parent the parent class loader
     */
    ProviderFirstClassLoader(final URL jarPath, final ClassLoader parent) {
      super(new URL[] { jarPath }, parent);
    }

    /**
     * For the {@link SignerProvider} service file, the files found at this loader's location are returned first,
     * followed by the files found by the parent class loader (without duplicates). For all other resources, the
     * default behaviour applies.
     */
    @Override
    public Enumeration<URL> getResources(final String name) throws IOException {
      if (!SERVICE_FILE.equals(name)) {
        return super.getResources(name);
      }
      final Map<String, URL> urls = new LinkedHashMap<>();
      for (final URL url : Collections.list(this.findResources(name))) {
        urls.putIfAbsent(url.toExternalForm(), url);
      }
      for (final URL url : Collections.list(this.getParent().getResources(name))) {
        urls.putIfAbsent(url.toExternalForm(), url);
      }
      return Collections.enumeration(urls.values());
    }
  }

}
