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

import java.util.Optional;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import it.infn.mw.iam.persistence.model.OAuth2RefreshTokenEntity;
import it.infn.mw.iam.persistence.repository.IamOAuthRefreshTokenRepository;

@Service
public class CachedRefreshTokenStore {

  private static final String ATTRIBUTE = CachedRefreshTokenStore.class.getName() + ".token";

  private final IamOAuthRefreshTokenRepository tokenRepository;
  private final boolean enabled;

  public CachedRefreshTokenStore(IamOAuthRefreshTokenRepository tokenRepository,
      @Value("${cache.enabled:true}") boolean enabled) {
    this.tokenRepository = tokenRepository;
    this.enabled = enabled;
  }

  private RequestAttributes currentRequest() {
    RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
    return enabled && attributes instanceof ServletRequestAttributes ? attributes : null;
  }

  // The token endpoint needs one entry per request. Never use a token as an attribute name.
  public Optional<OAuth2RefreshTokenEntity> getToken(String token) {
    RequestAttributes request = currentRequest();
    if (request == null || token == null) {
      return tokenRepository.findByTokenValue(token);
    }

    Object cached = request.getAttribute(ATTRIBUTE, RequestAttributes.SCOPE_REQUEST);
    if (cached instanceof OAuth2RefreshTokenEntity entity && token.equals(entity.getValue())) {
      return Optional.of(entity);
    }

    Optional<OAuth2RefreshTokenEntity> result = tokenRepository.findByTokenValue(token);
    result.ifPresent(entity ->
        request.setAttribute(ATTRIBUTE, entity, RequestAttributes.SCOPE_REQUEST));
    return result;
  }

  private void invalidate() {
    RequestAttributes request = currentRequest();
    if (request != null) {
      request.removeAttribute(ATTRIBUTE, RequestAttributes.SCOPE_REQUEST);
    }
  }

  public void delete(OAuth2RefreshTokenEntity token) {
    invalidate();
    tokenRepository.delete(token);
  }

  public OAuth2RefreshTokenEntity save(OAuth2RefreshTokenEntity token) {
    invalidate();
    return tokenRepository.save(token);
  }
}
