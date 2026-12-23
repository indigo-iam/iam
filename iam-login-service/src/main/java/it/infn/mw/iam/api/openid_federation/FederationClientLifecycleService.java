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
package it.infn.mw.iam.api.openid_federation;

import java.text.ParseException;
import java.util.Optional;

import javax.persistence.EntityManager;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import it.infn.mw.iam.api.client.registration.service.ClientRegistrationService;
import it.infn.mw.iam.api.client.service.ClientService;
import it.infn.mw.iam.api.common.client.RegisteredClientDTO;
import it.infn.mw.iam.persistence.model.ClientDetailsEntity;
import it.infn.mw.iam.persistence.repository.client.IamClientRepository;

@Service
public class FederationClientLifecycleService {

  private final IamClientRepository clientRepo;
  private final ClientService clientService;
  private final ClientRegistrationService clientRegistrationService;
  private final EntityManager em;

  public FederationClientLifecycleService(IamClientRepository clientRepo,
      ClientService clientService, ClientRegistrationService clientRegistrationService,
      EntityManager em) {
    this.clientRepo = clientRepo;
    this.clientService = clientService;
    this.clientRegistrationService = clientRegistrationService;
    this.em = em;
  }

  @Transactional
  public RegisteredClientDTO invalidateAndRegister(String entityId, RegisteredClientDTO clientDto)
      throws ParseException {

    Optional<ClientDetailsEntity> existingClient = clientRepo.findByEntityId(entityId);

    if (existingClient.isPresent()) {
      clientService.deleteClient(existingClient.get());
    }

    // Force the DELETE to the database before the INSERT, so that a unique
    // constraint violation caused by a concurrent registration fails here,
    // inside this transaction, and rolls everything back.
    em.flush();

    RegisteredClientDTO registered = clientRegistrationService.registerClient(clientDto, null);

    // Also force the INSERT now, rather than deferring it to commit time,
    // so that the DataIntegrityViolationException (if any) is thrown (and
    // translated) before the transaction is committed.
    em.flush();

    return registered;
  }
}
