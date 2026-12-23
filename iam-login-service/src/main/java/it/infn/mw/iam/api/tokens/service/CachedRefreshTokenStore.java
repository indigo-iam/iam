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
package it.infn.mw.iam.api.tokens.service;

import static it.infn.mw.iam.config.CacheConfig.TOKEN_CACHE_RESOLVER;

import java.util.Optional;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.cache.interceptor.SimpleCacheResolver;
import org.springframework.cache.support.NoOpCacheManager;
import org.springframework.stereotype.Service;

import it.infn.mw.iam.persistence.model.OAuth2RefreshTokenEntity;
import it.infn.mw.iam.persistence.repository.IamOAuthRefreshTokenRepository;

@Service
public class CachedRefreshTokenStore {

    public static final String CACHE_NAME = "RefreshTokenEntity";

    private final IamOAuthRefreshTokenRepository tokenRepository;

    private final CacheManager cacheManager;

    public CachedRefreshTokenStore(
            IamOAuthRefreshTokenRepository tokenRepository,
            @Qualifier(TOKEN_CACHE_RESOLVER) SimpleCacheResolver resolver) {

        this.tokenRepository = tokenRepository;
        this.cacheManager = resolver.getCacheManager();
    }

    @CacheEvict(cacheNames = CACHE_NAME, cacheResolver = TOKEN_CACHE_RESOLVER,
        key = "#token.value", condition = "#token?.value != null")
    public void delete(OAuth2RefreshTokenEntity token) {
        tokenRepository.delete(token);
    }

    @CacheEvict(cacheNames = CACHE_NAME, cacheResolver = TOKEN_CACHE_RESOLVER,
        key = "#token.value", condition = "#token?.value != null")
    public OAuth2RefreshTokenEntity save(OAuth2RefreshTokenEntity token) {
        return tokenRepository.save(token);
    }

    @Cacheable(cacheNames = CACHE_NAME, cacheResolver = TOKEN_CACHE_RESOLVER,
        key = "#token", condition = "#token != null", unless = "#result == null")
    public Optional<OAuth2RefreshTokenEntity> getToken(String token) {
        return tokenRepository.findByTokenValue(token);
    }

    public void evictAll(Iterable<OAuth2RefreshTokenEntity> tokens) {
        if (cacheManager instanceof NoOpCacheManager) {
            return;
        }
        Cache cache = cacheManager.getCache(CACHE_NAME);

        if (cache != null) {
            tokens.forEach(token -> cache.evictIfPresent(token.getValue()));
        }
    }

}
