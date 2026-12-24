/**
 * Copyright (c) Istituto Nazionale di Fisica Nucleare (INFN). 2016-2021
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
package it.infn.mw.iam.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@ConfigurationProperties("cache")
@Configuration
public class CacheProperties {

  public class RedisProperties {

    private boolean enabled = false;

    public boolean isEnabled() {
      return enabled;
    }

    public void setEnabled(boolean enable) {
      this.enabled = enable;
    }

  }

  private boolean enabled = true;

  private long tokenEndpointCacheTtlSecs = 0;

  public long getTokenEndpointCacheTtlSecs() {
    return tokenEndpointCacheTtlSecs;
  }

  public void setTokenEndpointCacheTtlSecs(long ttl) {
    if (ttl < 0) {
      throw new IllegalArgumentException("cache.token-endpoint-cache-ttl-secs must be non-negative");
    }
    this.tokenEndpointCacheTtlSecs = ttl;
  }

  private long oidcDiscoveryCleanupPeriodSecs = 86400;

  private long defaultCacheSize = 1000;

  private long scopeMatcherCleanupPeriodSecs = 0;
  private long signatureValidationCacheSize = 0;

  public long getScopeMatcherCleanupPeriodSecs() {
    return scopeMatcherCleanupPeriodSecs;
  }

  public void setScopeMatcherCleanupPeriodSecs(long seconds) {
    if (seconds < 0) {
      throw new IllegalArgumentException("cache.scope-matcher-cleanup-period-secs must be non-negative");
    }
    this.scopeMatcherCleanupPeriodSecs = seconds;
  }

  public long getSignatureValidationCacheSize() {
    return signatureValidationCacheSize;
  }

  public void setSignatureValidationCacheSize(long size) {
    if (size < 0) {
      throw new IllegalArgumentException("cache.signature-validation-cache-size must be non-negative");
    }
    this.signatureValidationCacheSize = size;
  }

  private RedisProperties redis = new RedisProperties();

  public boolean isEnabled() {
    return enabled;
  }

  public void setEnabled(boolean enable) {
    this.enabled = enable;
  }

  public long getOidcDiscoveryCleanupPeriodSecs() {
    return oidcDiscoveryCleanupPeriodSecs;
  }

  public void setOidcDiscoveryCleanupPeriodSecs(long oidcDiscoveryCleanupPeriodSecs) {
    this.oidcDiscoveryCleanupPeriodSecs = oidcDiscoveryCleanupPeriodSecs;
  }

  public long getDefaultCacheSize() {
    return defaultCacheSize;
  }

  public void setDefaultCacheSize(long defaultCacheSize) {
    this.defaultCacheSize = defaultCacheSize;
  }

  public RedisProperties getRedis() {
    return redis;
  }

  public void setRedis(RedisProperties redis) {
    this.redis = redis;
  }

}
