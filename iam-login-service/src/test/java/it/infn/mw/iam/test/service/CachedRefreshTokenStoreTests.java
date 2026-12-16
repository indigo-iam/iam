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
package it.infn.mw.iam.test.service;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import it.infn.mw.iam.api.tokens.service.CachedRefreshTokenStore;
import it.infn.mw.iam.persistence.model.OAuth2RefreshTokenEntity;
import it.infn.mw.iam.persistence.repository.IamOAuthRefreshTokenRepository;

class CachedRefreshTokenStoreTests {

  private final IamOAuthRefreshTokenRepository repo = mock(IamOAuthRefreshTokenRepository.class);
  private final CachedRefreshTokenStore store = new CachedRefreshTokenStore(repo, true);
  private final OAuth2RefreshTokenEntity token = mock(OAuth2RefreshTokenEntity.class);
  private RequestAttributes previous;

  @BeforeEach
  void setup() {
    previous = RequestContextHolder.getRequestAttributes();
    when(token.getValue()).thenReturn("first");
    when(repo.findByTokenValue("first")).thenReturn(Optional.of(token));
    newRequest();
  }

  private void newRequest() {
    RequestContextHolder.setRequestAttributes(
        new ServletRequestAttributes(new MockHttpServletRequest()));
  }

  @AfterEach
  void restoreRequest() {
    RequestContextHolder.setRequestAttributes(previous);
  }

  @Test
  void repeatedReadsAreLocalToOneRequest() {
    for (int i = 0; i < 3; i++) {
      assertSame(token, store.getToken("first").orElseThrow());
    }
    verify(repo).findByTokenValue("first");

    newRequest();
    when(repo.findByTokenValue("first")).thenReturn(Optional.empty());
    assertTrue(store.getToken("first").isEmpty());
    verify(repo, times(2)).findByTokenValue("first");
  }

  @Test
  void differentValuesAreIsolatedAndMissesAreNotCached() {
    store.getToken("first");
    when(repo.findByTokenValue("second")).thenReturn(Optional.empty());
    assertTrue(store.getToken("second").isEmpty());
    assertTrue(store.getToken("second").isEmpty());
    verify(repo, times(2)).findByTokenValue("second");
  }

  @Test
  void writesInvalidateTheCurrentRequest() {
    store.getToken("first");
    store.save(token);
    verify(repo).save(token);
    store.getToken("first");
    verify(repo, times(2)).findByTokenValue("first");
    store.delete(token);
    verify(repo).delete(token);
    when(repo.findByTokenValue("first")).thenReturn(Optional.empty());
    assertTrue(store.getToken("first").isEmpty());
    verify(repo, times(3)).findByTokenValue("first");
  }

  @Test
  void noRequestBypassesCache() {
    RequestContextHolder.resetRequestAttributes();
    store.getToken("first");
    store.getToken("first");
    verify(repo, times(2)).findByTokenValue("first");
  }

  @Test
  void disabledCacheAlwaysReadsRepository() {
    CachedRefreshTokenStore disabled = new CachedRefreshTokenStore(repo, false);
    disabled.getToken("first");
    disabled.getToken("first");
    verify(repo, times(2)).findByTokenValue("first");
  }
}
