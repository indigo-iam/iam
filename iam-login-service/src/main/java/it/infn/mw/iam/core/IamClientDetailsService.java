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
package it.infn.mw.iam.core;


import static it.infn.mw.iam.config.CacheConfig.TOKEN_CACHE_RESOLVER;

import org.springframework.cache.annotation.Cacheable;
import org.springframework.security.oauth2.provider.ClientDetails;
import org.springframework.security.oauth2.provider.ClientDetailsService;
import org.springframework.security.oauth2.provider.ClientRegistrationException;
import org.springframework.stereotype.Service;

import it.infn.mw.iam.persistence.repository.client.IamClientRepository;
import it.infn.mw.iam.api.client.service.DefaultClientService;

@SuppressWarnings("deprecation")
@Service
public class IamClientDetailsService implements ClientDetailsService {

  private final IamClientRepository clientRepo;

  public IamClientDetailsService(IamClientRepository clientRepo) {
    this.clientRepo = clientRepo;
  }
  
  @Cacheable(cacheNames = DefaultClientService.CACHE_NAME, cacheResolver = TOKEN_CACHE_RESOLVER,
      key = "#clientId", condition = "#clientId != null", unless = "#result == null")
  @Override
  public ClientDetails loadClientByClientId(String clientId) throws ClientRegistrationException {

    return clientRepo.findByClientId(clientId).orElse(null);
  }

}
