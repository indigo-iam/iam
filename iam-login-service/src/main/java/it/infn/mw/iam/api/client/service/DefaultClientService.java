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
package it.infn.mw.iam.api.client.service;

import static it.infn.mw.iam.config.CacheConfig.TOKEN_CACHE_RESOLVER;

import java.time.Clock;
import java.time.LocalDate;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;

import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.cache.annotation.Caching;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import it.infn.mw.iam.audit.events.client.ClientCreatedEvent;
import it.infn.mw.iam.core.oauth.scope.matchers.DefaultScopeMatcherRegistry;
import it.infn.mw.iam.persistence.model.ClientDetailsEntity;
import it.infn.mw.iam.persistence.model.ClientLastUsedEntity;
import it.infn.mw.iam.persistence.model.IamAccount;
import it.infn.mw.iam.persistence.model.IamAccountClient;
import it.infn.mw.iam.persistence.repository.client.ClientSpecs;
import it.infn.mw.iam.persistence.repository.client.IamAccountClientRepository;
import it.infn.mw.iam.persistence.repository.client.IamClientRepository;

@Service
@Transactional
public class DefaultClientService implements ClientService {

  public static final String CACHE_NAME = "clientDetailsEntities";

  private final Clock clock;

  private final IamClientRepository clientRepo;
  private final IamAccountClientRepository accountClientRepo;

  private ApplicationEventPublisher eventPublisher;

  public DefaultClientService(Clock clock, IamClientRepository clientRepo,
      IamAccountClientRepository accountClientRepo, ApplicationEventPublisher eventPublisher) {
    this.clock = clock;
    this.clientRepo = clientRepo;
    this.accountClientRepo = accountClientRepo;
    this.eventPublisher = eventPublisher;
  }

  @Override
  public ClientDetailsEntity saveNewClient(ClientDetailsEntity client) {
    client.setCreatedAt(Date.from(clock.instant()));
    eventPublisher.publishEvent(new ClientCreatedEvent(this, client));
    return clientRepo.save(client);
  }


  private Supplier<IamAccountClient> newAccountClient(IamAccount owner,
      ClientDetailsEntity client) {
    return () -> {
      IamAccountClient ac = new IamAccountClient();
      ac.setAccount(owner);
      ac.setClient(client);
      ac.setCreationTime(Date.from(clock.instant()));
      return accountClientRepo.save(ac);
    };
  }

  @Override
  public ClientDetailsEntity linkClientToAccount(ClientDetailsEntity client, IamAccount owner) {
    IamAccountClient ac = accountClientRepo.findByAccountAndClient(owner, client)
      .orElseGet(newAccountClient(owner, client));
    return ac.getClient();
  }

  @Override
  public ClientDetailsEntity unlinkClientFromAccount(ClientDetailsEntity client, IamAccount owner) {

    accountClientRepo.findByAccountAndClient(owner, client).ifPresent(accountClientRepo::delete);

    return client;
  }

  @Override
  @Caching (evict = {
    @CacheEvict(cacheNames = CACHE_NAME, cacheResolver = TOKEN_CACHE_RESOLVER,
        key = "#client.clientId", condition = "#client != null && #client.clientId != null"),
    @CacheEvict(cacheNames = DefaultScopeMatcherRegistry.SCOPE_CACHE_KEY, key = "{#client?.id}")
    }
  )  
  public ClientDetailsEntity updateClient(ClientDetailsEntity client) {

    return clientRepo.save(client);
  }

  @Override
  @CacheEvict(cacheNames = CACHE_NAME, cacheResolver = TOKEN_CACHE_RESOLVER,
      key = "#client.clientId", condition = "#client != null && #client.clientId != null")
  public ClientDetailsEntity updateClientStatus(ClientDetailsEntity client, boolean status,
      String userId) {
    client.setActive(status);
    client.setStatusChangedBy(userId);
    client.setStatusChangedOn(Date.from(clock.instant()));
    return clientRepo.save(client);
  }

  @Override
  @Cacheable(cacheNames = CACHE_NAME, cacheResolver = TOKEN_CACHE_RESOLVER,
      key = "#clientId", condition = "#clientId != null", unless = "#result == null")
  public Optional<ClientDetailsEntity> findClientByClientId(String clientId) {
    return clientRepo.findByClientId(clientId);
  }

  @Override 
  public Optional<ClientDetailsEntity> findClientByClientIdFromDatabase(String clientId) {
    return clientRepo.findByClientId(clientId);
  }
  @Override
  public Optional<ClientDetailsEntity> findClientByClientIdAndMarkUsed(String clientId) {
    Optional<ClientDetailsEntity> client = findClientByClientIdFromDatabase(clientId);
    client.filter(ClientDetailsEntity::isActive).ifPresent(this::updateLastUsed);
    return client;
  }


  @Override
  public Optional<ClientDetailsEntity> findClientByClientIdAndAccount(String clientId,
      IamAccount account) {

    Optional<ClientDetailsEntity> maybeClient = clientRepo.findByClientId(clientId);

    if (maybeClient.isPresent()) {
      return accountClientRepo.findByAccountAndClientId(account, maybeClient.get().getId())
        .map(IamAccountClient::getClient);
    }

    return Optional.empty();
  }

  @Override
  @CacheEvict(cacheNames = CACHE_NAME, cacheResolver = TOKEN_CACHE_RESOLVER,
      key = "#client.clientId", beforeInvocation = true,
      condition = "#client != null && #client.clientId != null")
  public void deleteClient(ClientDetailsEntity client) {
    accountClientRepo.deleteByClientId(client.getId());
    clientRepo.delete(client);
  }

  @Override
  public Page<ClientDetailsEntity> findAll(Pageable page) {
    return clientRepo.findAll(page);
  }

  @Override
  public List<ClientDetailsEntity> findAll() {
    return clientRepo.findAll();
  }

  @Override
  public Page<ClientDetailsEntity> findAllDynamicallyRegistered(Pageable page) {
    return clientRepo.findAll(ClientSpecs.isDynamicallyRegistered(), page);
  }

  @Override
  public Page<IamAccountClient> findClientOwners(String clientId, Pageable page) {
    return accountClientRepo.findByClientClientId(clientId, page);
  }

  @Override
  public void useClient(ClientDetailsEntity client) {
    updateLastUsed(client);
  }

  private void updateLastUsed(ClientDetailsEntity client) {

    LocalDate today = LocalDate.now(clock);
    if (client.getClientLastUsed() == null) {
      client.setClientLastUsed(new ClientLastUsedEntity(client, today));
      return;
    }
    if (!today.equals(client.getClientLastUsed().getLastUsed())) {
      client.getClientLastUsed().setLastUsed(today);
    }
  }

}
