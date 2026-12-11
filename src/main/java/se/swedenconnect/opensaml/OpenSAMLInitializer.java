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

import java.util.HashMap;
import java.util.Map;

import org.opensaml.core.config.ConfigurationProperties;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.core.config.InitializationService;
import org.opensaml.core.xml.config.XMLObjectProviderRegistry;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import net.shibboleth.shared.codec.Base64Support;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.xml.ParserPool;
import net.shibboleth.shared.xml.impl.BasicParserPool;

/**
 * Singleton class for initialization and configuration of the OpenSAML library.
 *
 * @author Martin Lindström (martin@idsec.se)
 */
public class OpenSAMLInitializer {

  /** Logger instance. */
  private static final Logger log = LoggerFactory.getLogger(OpenSAMLInitializer.class);

  /** OpenSAML property for the maximum number of attributes on an XML element. */
  public static final String ELEMENT_ATTRIBUTE_LIMIT_PROPERTY = "opensaml.config.xml.elementAttributeLimit";

  /** OpenSAML property for the maximum number of attributes on an XML element in decrypted content. */
  public static final String DECRYPTION_ELEMENT_ATTRIBUTE_LIMIT_PROPERTY =
      "opensaml.config.xml.decryption.elementAttributeLimit";

  /** OpenSAML property for the maximum XML element depth. */
  public static final String MAX_ELEMENT_DEPTH_PROPERTY = "opensaml.config.xml.maxElementDepth";

  /** The default maximum number of attributes on an XML element. */
  public static final int DEFAULT_ELEMENT_ATTRIBUTE_LIMIT = 100;

  /** The default maximum XML element depth (same as OpenSAML's default). */
  public static final int DEFAULT_MAX_ELEMENT_DEPTH = 25;

  /** Whether OpenSAML already has been initialized. */
  private volatile boolean initialized;

  /** The initializer may be assigned a configured parser pool. */
  private ParserPool parserPool;

  /** Builder features for the default parser pool. */
  private static final Map<String, Boolean> builderFeatures;

  static {
    builderFeatures = new HashMap<>();
    builderFeatures.put("http://apache.org/xml/features/disallow-doctype-decl", Boolean.TRUE);
    builderFeatures.put("http://apache.org/xml/features/validation/schema/normalized-value", Boolean.FALSE);
    builderFeatures.put("http://javax.xml.XMLConstants/feature/secure-processing", Boolean.TRUE);
  }

  /** The singleton instance. */
  private static final OpenSAMLInitializer INSTANCE = new OpenSAMLInitializer();

  /**
   * Returns the initializer instance.
   *
   * @return the initializer instance
   */
  public static OpenSAMLInitializer getInstance() {
    return INSTANCE;
  }

  /**
   * Predicate that tells if the OpenSAML library already has been initialized.
   *
   * @return if the library has been initialized true is returned, otherwise false
   */
  public boolean isInitialized() {
    return this.initialized;
  }

  /**
   * Initializes the OpenSAML library.
   *
   * <p>
   * The {@link OpenSAMLInitializerConfig#preInitialize()} for all supplied {@code customConfigs} are called in order
   * before OpenSAML is initialized ({@link InitializationService#initialize()}. After OpenSAML has been initialized,
   * all {@link OpenSAMLInitializerConfig#postInitialize()} methods are invoked.
   * </p>
   * <p>
   * If the system properties {@value #ELEMENT_ATTRIBUTE_LIMIT_PROPERTY} and
   * {@value #DECRYPTION_ELEMENT_ATTRIBUTE_LIMIT_PROPERTY} are not set when OpenSAML is initialized, they are set to
   * {@value #DEFAULT_ELEMENT_ATTRIBUTE_LIMIT}.
   * </p>
   * <p>
   * If the system property {@value Base64Support#SANITIZE_WHITESPACE_PROPERTY_NAME} is not set, it is set to
   * {@code true}, so that {@link Base64Support} accepts whitespace in Base64 values with commons-codec 1.23.0 and later.
   * {@link Base64Support} reads the property when the class is loaded, so if it has already been loaded, the setting
   * has no effect and a warning is logged. To be safe, set the property at JVM startup.
   * </p>
   *
   * @param customConfigs
   *          custom configuration of OpenSAML
   * @throws Exception
   *           thrown if there is a problem initializing the library
   */
  public final synchronized void initialize(final OpenSAMLInitializerConfig... customConfigs) throws Exception {

    if (this.initialized) {
      log.info("OpenSAML library has already been initialized");
      return;
    }

    if (customConfigs != null) {
      for (final OpenSAMLInitializerConfig config : customConfigs) {
        log.debug("Invoking preInitialize for configurer '{}' ...", config.getName());
        config.preInitialize();
        log.debug("preInitialize for configurer '{}' was successfully executed", config.getName());
      }
    }

    setDefaultSystemProperty(ELEMENT_ATTRIBUTE_LIMIT_PROPERTY, String.valueOf(DEFAULT_ELEMENT_ATTRIBUTE_LIMIT));
    setDefaultSystemProperty(DECRYPTION_ELEMENT_ATTRIBUTE_LIMIT_PROPERTY,
        String.valueOf(DEFAULT_ELEMENT_ATTRIBUTE_LIMIT));

    // Base64Support reads this property when the class is loaded. Accessing the constant does not load the class.
    setDefaultSystemProperty(Base64Support.SANITIZE_WHITESPACE_PROPERTY_NAME, "true");
    if (!Base64Support.sanitize) {
      log.warn("Whitespace sanitizing in Base64Support is not active, Base64 values containing whitespace may fail to "
              + "decode with commons-codec 1.23.0 or later - the system property '{}' is '{}', or Base64Support was "
              + "loaded before it was set - set it to true at JVM startup",
          Base64Support.SANITIZE_WHITESPACE_PROPERTY_NAME,
          System.getProperty(Base64Support.SANITIZE_WHITESPACE_PROPERTY_NAME));
    }

    log.debug("Initializing OpenSAML library...");

    InitializationService.initialize();

    XMLObjectProviderRegistry registry;
    synchronized (ConfigurationService.class) {
      registry = ConfigurationService.get(XMLObjectProviderRegistry.class);
      if (registry == null) {
        log.debug("XMLObjectProviderRegistry did not exist in ConfigurationService, will be created");
        registry = new XMLObjectProviderRegistry();
        ConfigurationService.register(XMLObjectProviderRegistry.class, registry);
      }
    }
    if (this.parserPool != null) {
      log.debug("Installing configured parser pool to XMLObjectProviderRegistry...");
      registry.setParserPool(this.parserPool);
    }
    else if (registry.getParserPool() == null) {
      log.debug("Installing default parser pool to XMLObjectProviderRegistry...");
      registry.setParserPool(createDefaultParserPool());
    }

    log.info("OpenSAML library successfully initialized");

    if (customConfigs != null) {
      for (final OpenSAMLInitializerConfig config : customConfigs) {
        log.debug("Invoking postInitialize for configurer '{}' ...", config.getName());
        config.postInitialize();
        log.debug("postInitialize for configurer '{}' was successfully executed", config.getName());
      }
    }

    this.initialized = true;
  }

  /**
   * Set the global ParserPool to configure.
   *
   * @param parserPool
   *          the parserPool to assign
   */
  public void setParserPool(final ParserPool parserPool) {
    this.parserPool = parserPool;
    if (this.isInitialized()) {
      log.info("OpenSAML library has already been initialized - setting supplied parser pool to registry");
      XMLObjectProviderRegistrySupport.setParserPool(parserPool);
    }
  }

  /**
   * Sets a system property if it is not already set.
   *
   * @param name the property name
   * @param value the value to set
   */
  private static void setDefaultSystemProperty(final String name, final String value) {
    if (System.getProperty(name) == null) {
      log.debug("Setting system property '{}' to '{}'", name, value);
      System.setProperty(name, value);
    }
  }

  /**
   * Creates a basic parser pool with default settings.
   * <p>
   * The element attribute limit and maximum element depth are read from the OpenSAML configuration properties
   * {@value #ELEMENT_ATTRIBUTE_LIMIT_PROPERTY} and {@value #MAX_ELEMENT_DEPTH_PROPERTY}. If not set,
   * {@value #DEFAULT_ELEMENT_ATTRIBUTE_LIMIT} and {@value #DEFAULT_MAX_ELEMENT_DEPTH} are used.
   * </p>
   *
   * @return the default parser pool
   * @throws ComponentInitializationException for init errors
   */
  public static ParserPool createDefaultParserPool() throws ComponentInitializationException {
    final ConfigurationProperties props = ConfigurationService.getConfigurationProperties();
    final Map<String, Object> builderAttributes = new HashMap<>();
    builderAttributes.put("jdk.xml.elementAttributeLimit", Integer.valueOf(
        props.getProperty(ELEMENT_ATTRIBUTE_LIMIT_PROPERTY, String.valueOf(DEFAULT_ELEMENT_ATTRIBUTE_LIMIT))));
    builderAttributes.put("jdk.xml.maxElementDepth", Integer.valueOf(
        props.getProperty(MAX_ELEMENT_DEPTH_PROPERTY, String.valueOf(DEFAULT_MAX_ELEMENT_DEPTH))));

    final BasicParserPool basicParserPool = new BasicParserPool();
    basicParserPool.setMaxPoolSize(100);
    basicParserPool.setCoalescing(true);
    basicParserPool.setIgnoreComments(true);
    basicParserPool.setIgnoreElementContentWhitespace(true);
    basicParserPool.setNamespaceAware(true);
    basicParserPool.setBuilderFeatures(builderFeatures);
    basicParserPool.setBuilderAttributes(builderAttributes);
    basicParserPool.initialize();
    return basicParserPool;
  }

  // Hidden constructor
  protected OpenSAMLInitializer() {
  }

}
