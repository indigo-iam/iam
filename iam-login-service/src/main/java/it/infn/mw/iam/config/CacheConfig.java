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

import java.time.Duration;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.cache.RedisCacheManagerBuilderCustomizer;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.cache.CacheManager;
import org.springframework.cache.caffeine.CaffeineCacheManager;
import org.springframework.cache.interceptor.SimpleCacheResolver;
import org.springframework.cache.support.NoOpCacheManager;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.cache.RedisCacheConfiguration;

import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;

import it.infn.mw.iam.api.client.service.DefaultClientService;
import it.infn.mw.iam.api.tokens.service.CachedRefreshTokenStore;
import it.infn.mw.iam.core.jwk.IamJWTSigningService;
import it.infn.mw.iam.core.oauth.discovery.DefaultOidcDiscoveryService;
import it.infn.mw.iam.core.oauth.scope.IamSystemScopeService;
import it.infn.mw.iam.core.oauth.scope.matchers.DefaultScopeMatcherRegistry;
import it.infn.mw.iam.core.web.wellknown.IamWellKnownInfoProvider;

@Configuration
public class CacheConfig {

  public static final String TOKEN_CACHE_RESOLVER = "tokenEndpointCacheResolver";

  private final CacheProperties cacheProps;
  private Duration wellKnownTtl = Duration.ofSeconds(300);

  @Value("${task.wellKnownCacheCleanupPeriodSecs:300}")
  void setWellKnownTtl(long seconds) {
    if (seconds <= 0) {
      throw new IllegalArgumentException("task.wellKnownCacheCleanupPeriodSecs must be positive");
    }
    wellKnownTtl = Duration.ofSeconds(seconds);
  }

  CacheConfig(CacheProperties cacheProps) {
    this.cacheProps = cacheProps;
  }

  // Resolve disabled operations against a no-op manager before a provider can
  // create a cache dynamically. Leave the default manager for existing caches.
  @Bean(TOKEN_CACHE_RESOLVER)
  SimpleCacheResolver tokenEndpointCacheResolver(CacheManager manager) {
    boolean enabled = cacheProps.isEnabled() && cacheProps.getTokenEndpointCacheTtlSecs() > 0
        && !cacheProps.getRedis().isEnabled() && manager instanceof CaffeineCacheManager;
    return new SimpleCacheResolver(enabled ? manager : new NoOpCacheManager());
  }

  @Bean
  @ConditionalOnExpression("${cache.enabled} == false")
  CacheManager fakeCacheManager() {
    return new NoOpCacheManager();
  }

  @Bean
  Ticker wellKnownTicker() {
    return Ticker.systemTicker();
  }

  @Bean
  @ConditionalOnExpression("${cache.enabled} == true and ${cache.redis.enabled} == false")
  CacheManager localCacheManager(Ticker wellKnownTicker) {
    CaffeineCacheManager cacheManager = new CaffeineCacheManager();

    cacheManager.registerCustomCache(IamWellKnownInfoProvider.CACHE_KEY,
        Caffeine.newBuilder()
          .ticker(wellKnownTicker)
          .maximumSize(1)
          .expireAfterWrite(wellKnownTtl)
          .build());

    Caffeine<Object, Object> matchers =
        Caffeine.newBuilder().maximumSize(cacheProps.getDefaultCacheSize());
    long matcherTtl = cacheProps.getScopeMatcherCleanupPeriodSecs();
    if (matcherTtl > 0) {
      matchers.expireAfterWrite(Duration.ofSeconds(matcherTtl));
    }
    cacheManager.registerCustomCache(DefaultScopeMatcherRegistry.SCOPE_CACHE_KEY, matchers.build());

    cacheManager.registerCustomCache(DefaultOidcDiscoveryService.CACHE_NAME,
        Caffeine.newBuilder()
          .maximumSize(cacheProps.getDefaultCacheSize())
          .expireAfterWrite(Duration.ofSeconds(cacheProps.getOidcDiscoveryCleanupPeriodSecs()))
          .build());

    if (cacheProps.getTokenEndpointCacheTtlSecs() > 0) {
      Duration ttl = Duration.ofSeconds(cacheProps.getTokenEndpointCacheTtlSecs());

      // System scopes, single entry
      cacheManager.registerCustomCache(IamSystemScopeService.CACHE_NAME,
          Caffeine.newBuilder().maximumSize(1).expireAfterWrite(ttl).build());

      // Clients cache
      cacheManager.registerCustomCache(DefaultClientService.CACHE_NAME,
          Caffeine.newBuilder()
            .maximumSize(cacheProps.getDefaultCacheSize())
            .expireAfterWrite(ttl)
            .build());

      // Refresh tokens cache
      cacheManager.registerCustomCache(CachedRefreshTokenStore.CACHE_NAME,
          Caffeine.newBuilder()
            .maximumSize(cacheProps.getDefaultCacheSize())
            .expireAfterWrite(ttl)
            .build());
    }

    Caffeine<Object, Object> signatures =
        Caffeine.newBuilder().expireAfterWrite(Duration.ofHours(1));
    if (cacheProps.getSignatureValidationCacheSize() > 0) {
      signatures.maximumSize(cacheProps.getSignatureValidationCacheSize());
    }
    cacheManager.registerCustomCache(IamJWTSigningService.SIGNATURE_VALIDATION_CACHE,
        signatures.build());

    return cacheManager;
  }

  @Bean
  @ConditionalOnExpression("${cache.enabled} == true and ${cache.redis.enabled} == true")
  RedisCacheManagerBuilderCustomizer redisCacheManagerBuilderCustomizer() {

    RedisCacheConfiguration config =
        RedisCacheConfiguration.defaultCacheConfig().disableCachingNullValues();

    // Older versions wrote persistent entries and cleared them on a schedule.
    RedisCacheConfiguration wellKnown =
        config.prefixCacheNameWith("ttl-v1::").entryTtl(wellKnownTtl);
    return builder -> builder.withCacheConfiguration(IamWellKnownInfoProvider.CACHE_KEY, wellKnown)
      .withCacheConfiguration(DefaultScopeMatcherRegistry.SCOPE_CACHE_KEY, config)
      .withCacheConfiguration(DefaultOidcDiscoveryService.CACHE_NAME,
          config.entryTtl(Duration.ofSeconds(cacheProps.getOidcDiscoveryCleanupPeriodSecs())))
      .withCacheConfiguration(IamJWTSigningService.SIGNATURE_VALIDATION_CACHE,
          config.entryTtl(Duration.ofSeconds(3600)));
  }

}
