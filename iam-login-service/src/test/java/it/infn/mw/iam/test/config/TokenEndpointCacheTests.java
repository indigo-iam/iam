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
package it.infn.mw.iam.test.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.cache.RedisCacheManagerBuilderCustomizer;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.cache.caffeine.CaffeineCache;
import org.springframework.cache.concurrent.ConcurrentMapCacheManager;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.cache.RedisCacheManager;
import org.springframework.data.redis.connection.RedisConnectionFactory;

import it.infn.mw.iam.api.client.service.DefaultClientService;
import it.infn.mw.iam.api.tokens.service.CachedRefreshTokenStore;
import it.infn.mw.iam.config.CacheConfig;
import it.infn.mw.iam.config.CacheProperties;
import it.infn.mw.iam.core.IamClientDetailsService;
import it.infn.mw.iam.core.jwk.IamJWTSigningService;
import it.infn.mw.iam.core.oauth.discovery.DefaultOidcDiscoveryService;
import it.infn.mw.iam.core.oauth.scope.IamSystemScopeService;
import it.infn.mw.iam.core.oauth.scope.matchers.DefaultScopeMatcherRegistry;
import it.infn.mw.iam.core.oauth.scope.matchers.ScopeMatcherRegistry;
import it.infn.mw.iam.persistence.model.ClientDetailsEntity;
import it.infn.mw.iam.persistence.repository.IamScopeRepository;
import it.infn.mw.iam.persistence.repository.client.IamClientRepository;
import it.infn.mw.iam.core.web.wellknown.IamWellKnownInfoProvider;
import it.infn.mw.iam.persistence.model.OAuth2RefreshTokenEntity;
import it.infn.mw.iam.persistence.repository.IamOAuthRefreshTokenRepository;

class TokenEndpointCacheTests {

  @TestConfiguration(proxyBeanMethods = false)
  @EnableCaching(proxyTargetClass = true)
  @EnableConfigurationProperties
  @Import({CacheConfig.class, CacheProperties.class, CachedRefreshTokenStore.class,
      IamClientDetailsService.class, IamSystemScopeService.class})
  static class TestConfig {
  }

  private final ApplicationContextRunner runner =
      new ApplicationContextRunner().withUserConfiguration(TestConfig.class)
        .withBean(IamClientRepository.class, () -> mock(IamClientRepository.class))
        .withBean(IamScopeRepository.class, () -> mock(IamScopeRepository.class))
        .withBean(ScopeMatcherRegistry.class, () -> mock(ScopeMatcherRegistry.class))
        .withBean(IamOAuthRefreshTokenRepository.class,
            () -> mock(IamOAuthRefreshTokenRepository.class))
        .withPropertyValues("cache.enabled=true", "cache.redis.enabled=false");

  @Test
  void defaultKeepsExistingCachesOnly() {
    check(runner, false, true);
  }

  @Test
  void explicitZeroDisablesAllThreeCaches() {
    check(runner.withPropertyValues("cache.token-endpoint-cache-ttl-secs=0"), false, true);
  }

  @Test
  void negativeTtlFailsAtStartup() {
    runner.withPropertyValues("cache.token-endpoint-cache-ttl-secs=-1")
      .run(context -> assertNotNull(context.getStartupFailure()));
  }

  @Test
  void positiveTtlEnablesAllThreeLocalCaches() {
    check(runner.withPropertyValues("cache.token-endpoint-cache-ttl-secs=60"), true, true);
  }

  @Test
  void globalDisableTakesPrecedence() {
    check(
        runner.withPropertyValues("cache.enabled=false", "cache.token-endpoint-cache-ttl-secs=60"),
        false, false);
  }

  @Test
  void redisSelectionDoesNotCreateDynamicCaches() {
    check(runner
      .withPropertyValues("cache.redis.enabled=true", "cache.token-endpoint-cache-ttl-secs=60")
      .withBean(CacheManager.class, ConcurrentMapCacheManager::new), false, false);
  }

  @Test
  void redisWellKnownEntriesUseLegacyTtlAndSeparatePrefix() {
    runner.withPropertyValues("cache.redis.enabled=true", "task.wellKnownCacheCleanupPeriodSecs=17")
      .withBean(CacheManager.class, ConcurrentMapCacheManager::new)
      .run(context -> {
        var builder = RedisCacheManager.builder(mock(RedisConnectionFactory.class));
        context.getBean(RedisCacheManagerBuilderCustomizer.class).customize(builder);
        RedisCacheManager manager = builder.build();
        manager.afterPropertiesSet();
        String name = IamWellKnownInfoProvider.CACHE_KEY;
        var configs = manager.getCacheConfigurations();
        assertEquals(Duration.ofSeconds(17), configs.get(name).getTtl());
        assertEquals("ttl-v1::" + name + "::", configs.get(name).getKeyPrefixFor(name));
        assertEquals(Duration.ZERO, configs.get(DefaultScopeMatcherRegistry.SCOPE_CACHE_KEY).getTtl());
      });
  }

  private void check(ApplicationContextRunner contextRunner, boolean enabled, boolean local) {
    contextRunner.run(context -> {
      CacheManager manager = context.getBean(CacheManager.class);
      IamOAuthRefreshTokenRepository repo = context.getBean(IamOAuthRefreshTokenRepository.class);
      CachedRefreshTokenStore store = context.getBean(CachedRefreshTokenStore.class);
      OAuth2RefreshTokenEntity token = mock(OAuth2RefreshTokenEntity.class);
      when(token.getValue()).thenReturn("example");
      when(repo.findByTokenValue("example")).thenReturn(Optional.of(token));

      IamClientRepository clients = context.getBean(IamClientRepository.class);
      IamClientDetailsService details = context.getBean(IamClientDetailsService.class);
      when(clients.findByClientId("client")).thenReturn(Optional.of(mock(ClientDetailsEntity.class)));
      details.loadClientByClientId("client");
      details.loadClientByClientId("client");
      verify(clients, times(enabled ? 1 : 2)).findByClientId("client");

      IamSystemScopeService scopes = context.getBean(IamSystemScopeService.class);
      scopes.getAllUnSorted();
      scopes.getAllUnSorted();
      verify(context.getBean(IamScopeRepository.class), times(enabled ? 1 : 2)).findAll();

      // Null keys must reach the same repository methods as before caching.
      store.getToken(null);
      verify(repo).findByTokenValue(null);
      details.loadClientByClientId(null);
      verify(clients).findByClientId(null);

      if (local) {
        checkPolicy(manager, IamWellKnownInfoProvider.CACHE_KEY, 1, 300);
        checkPolicy(manager, DefaultScopeMatcherRegistry.SCOPE_CACHE_KEY, 1000, 0);
        checkPolicy(manager, DefaultOidcDiscoveryService.CACHE_NAME, 1000, 86400);
        checkPolicy(manager, IamJWTSigningService.SIGNATURE_VALIDATION_CACHE, 0, 3600);
      }

      assertTrue(store.getToken("example").isPresent());
      assertTrue(store.getToken("example").isPresent());
      verify(repo, times(enabled ? 1 : 2)).findByTokenValue("example");
      store.evictAll(java.util.List.of(token));
      assertTrue(store.getToken("example").isPresent());
      verify(repo, times(enabled ? 2 : 3)).findByTokenValue("example");

      assertEquals(enabled, manager.getCacheNames().contains(CachedRefreshTokenStore.CACHE_NAME));
      assertEquals(enabled, manager.getCacheNames().contains(DefaultClientService.CACHE_NAME));
      assertEquals(enabled, manager.getCacheNames().contains(IamSystemScopeService.CACHE_NAME));
      assertEquals(local, manager.getCacheNames().contains(IamWellKnownInfoProvider.CACHE_KEY));
    });
  }

  private void checkPolicy(CacheManager manager, String name, long size, long ttl) {
    CaffeineCache cache = (CaffeineCache) manager.getCache(name);
    assertTrue(cache.isAllowNullValues());
    var policy = cache.getNativeCache().policy();
    if (ttl == 0) {
      assertTrue(policy.expireAfterWrite().isEmpty());
    } else {
      assertEquals(ttl, policy.expireAfterWrite().orElseThrow().getExpiresAfter(TimeUnit.SECONDS));
    }
    if (size == 0) {
      assertTrue(policy.eviction().isEmpty());
    } else {
      assertEquals(size, policy.eviction().orElseThrow().getMaximum());
    }
  }

  @Test
  void zeroScopeMatcherTtlKeepsSizeLimitWithoutExpiration() {
    runner.withPropertyValues("cache.scope-matcher-cleanup-period-secs=0",
        "cache.default-cache-size=42", "cache.token-endpoint-cache-ttl-secs=60")
      .run(context -> checkPolicy(context.getBean(CacheManager.class),
          DefaultScopeMatcherRegistry.SCOPE_CACHE_KEY, 42, 0));
  }

  @Test
  void customPoliciesRespectLegacyWellKnownProperty() {
    runner.withPropertyValues("task.wellKnownCacheCleanupPeriodSecs=17",
        "cache.scope-matcher-cleanup-period-secs=23", "cache.default-cache-size=42",
        "cache.signature-validation-cache-size=5000", "cache.oidc-discovery-cleanup-period-secs=31")
      .run(context -> {
        CacheManager manager = context.getBean(CacheManager.class);
        checkPolicy(manager, IamWellKnownInfoProvider.CACHE_KEY, 1, 17);
        checkPolicy(manager, DefaultScopeMatcherRegistry.SCOPE_CACHE_KEY, 42, 23);
        checkPolicy(manager, DefaultOidcDiscoveryService.CACHE_NAME, 42, 31);
        checkPolicy(manager, IamJWTSigningService.SIGNATURE_VALIDATION_CACHE, 5000, 3600);
      });
  }

  @Test
  void rejectInvalidCachePolicies() {
    for (String property : java.util.List.of("task.wellKnownCacheCleanupPeriodSecs=0",
        "cache.scope-matcher-cleanup-period-secs=-1", "cache.signature-validation-cache-size=-1")) {
      runner.withPropertyValues(property).run(context -> assertNotNull(context.getStartupFailure()));
    }
  }
}
