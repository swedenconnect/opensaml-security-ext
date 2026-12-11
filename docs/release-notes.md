![Logo](https://docs.swedenconnect.se/technical-framework/img/sweden-connect.png)

# opensaml-security-ext

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![Maven Central](https://img.shields.io/maven-central/v/se.swedenconnect.opensaml/opensaml-security-ext.svg)

---

## Release Notes

### 4.2.5

**Date:** _not yet released_

-

### 4.2.4

**Date:** 2026-12-11

- The default maximum number of attributes allowed on an XML element is raised from 30 to 100. It can be changed with the system property `opensaml.config.xml.elementAttributeLimit` (and `opensaml.config.xml.decryption.elementAttributeLimit` for decrypted content).

- Fixed a problem where RSA-PSS signing with HSM keys could fail, depending on the order of the JAR files on the classpath. See [#118](https://github.com/swedenconnect/opensaml-security-ext/issues/118).

- A `SAMLObjectDecrypter` created from credentials now follows the algorithm rules of the installed decryption configuration. Before, it accepted all algorithms. Note that this means that RSA 1.5 key transport is no longer accepted by default. To allow it, call `setBlacklistedAlgorithms(Collections.emptyList())` on the decrypter. See [#119](https://github.com/swedenconnect/opensaml-security-ext/issues/119).

- Fixed decryption with HSM keys of messages where the key is encrypted with RSA 1.5, when the PKCS#11 workaround is enabled. See [#120](https://github.com/swedenconnect/opensaml-security-ext/issues/120).

- Encryption for EC keys now always uses key wrap, also when no security configuration profile is installed or when a custom profile is used. See [#121](https://github.com/swedenconnect/opensaml-security-ext/issues/121).

- The HSM workarounds for RSA-PSS signing and RSA-OAEP decryption now detect all types of RSA keys from the Sun PKCS#11 provider. See [#122](https://github.com/swedenconnect/opensaml-security-ext/issues/122).

- RSA-OAEP decryption with HSM keys no longer reveals, through its errors or its timing, which padding check failed. See [#123](https://github.com/swedenconnect/opensaml-security-ext/issues/123).

- Fixed RSA-OAEP decryption with HSM keys when MGF1 with SHA-224 is used. See [#124](https://github.com/swedenconnect/opensaml-security-ext/issues/124).

- The test mode of the RSA-PSS signing workaround no longer produces invalid signatures for other RSA algorithms. See [#125](https://github.com/swedenconnect/opensaml-security-ext/issues/125).

- The library now uses commons-codec 1.23.0. To make Base64 decoding work with this version, `OpenSAMLInitializer` sets the system property `net.shibboleth.shared.codec.base64.sanitizeWhitespace` to `true` if it is not already set. it is recommended to set this property at JVM startup. See the README and [#137](https://github.com/swedenconnect/opensaml-security-ext/issues/137).

### 4.2.3

**Date:** 2026-10-30

- Fixed Base64 decoding errors (for example of certificates and EC keys) caused by commons-codec 1.23.0. The library now depends on commons-codec 1.22.1 directly. If you declare commons-codec yourself, stay on 1.22.x until a shib-support release later than 9.2.3 fixes this.

- Dependency updates.

---

Copyright &copy; 2016-2026, [Sweden Connect](https://swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
