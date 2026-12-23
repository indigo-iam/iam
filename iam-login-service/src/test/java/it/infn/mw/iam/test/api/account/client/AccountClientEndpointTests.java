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
package it.infn.mw.iam.test.api.account.client;

import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Clock;
import java.util.Date;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import it.infn.mw.iam.IamLoginService;
import it.infn.mw.iam.persistence.model.ClientDetailsEntity;
import it.infn.mw.iam.persistence.model.IamAccount;
import it.infn.mw.iam.persistence.model.IamAccountClient;
import it.infn.mw.iam.persistence.repository.IamAccountRepository;
import it.infn.mw.iam.persistence.repository.client.IamAccountClientRepository;
import it.infn.mw.iam.persistence.repository.client.IamClientRepository;
import it.infn.mw.iam.test.core.CoreControllerTestSupport;
import it.infn.mw.iam.test.util.WithMockOAuthUser;
import it.infn.mw.iam.test.util.oauth.SecurityContextUtils;

@SpringBootTest(classes = {IamLoginService.class, CoreControllerTestSupport.class},
    webEnvironment = WebEnvironment.MOCK)
@AutoConfigureMockMvc
@Transactional
class AccountClientEndpointTests {

  @Autowired
  IamAccountRepository accountRepo;

  @Autowired
  IamAccountClientRepository accountClientRepo;

  @Autowired
  IamClientRepository clientRepo;

  @Autowired
  MockMvc mvc;

  @Autowired
  SecurityContextUtils context;

  @Autowired
  Clock clock;

  long clientsCount;

  @BeforeEach
  void setup() {
    context.cleanupSecurityContext();
    clientsCount = clientRepo.count();
  }

  @AfterEach
  void cleanup() {
    assertEquals(clientsCount, clientRepo.count());
  }

  private ClientDetailsEntity buildNewClient(String clientId) {
    ClientDetailsEntity entity = new ClientDetailsEntity();
    entity.setClientId(clientId);
    entity.setActive(true);
    entity.setClientName(clientId);
    return clientRepo.save(entity);
  }

  private IamAccountClient addNewClientFor(IamAccount a, ClientDetailsEntity c) {
    IamAccountClient accountClient = new IamAccountClient();
    accountClient.setAccount(a);
    accountClient.setClient(c);
    accountClient.setCreationTime(Date.from(clock.instant()));
    return accountClientRepo.save(accountClient);
  }

  private void getMyClientsWorksForAdmins() throws Exception {
    mvc.perform(get("/iam/account/me/clients"))
      .andDo(print())
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.Resources", is(empty())));

    IamAccount admin = accountRepo.findByUsername("admin").orElseThrow();
    ClientDetailsEntity clientAdmin = buildNewClient("client-admin");
    IamAccountClient accountClientAdmin = addNewClientFor(admin, clientAdmin);

    mvc.perform(get("/iam/account/me/clients"))
      .andDo(print())
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.totalResults", is(1)))
      .andExpect(jsonPath("$.Resources", not(empty())))
      .andExpect(jsonPath("$.Resources[0].client_id", is("client-admin")));

    IamAccount test = accountRepo.findByUsername("test").orElseThrow();
    ClientDetailsEntity clientTest = buildNewClient("client-test");
    IamAccountClient accountClientTest = addNewClientFor(test, clientTest);

    mvc.perform(get("/iam/account/me/clients"))
      .andDo(print())
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.totalResults", is(1)))
      .andExpect(jsonPath("$.Resources", not(empty())))
      .andExpect(jsonPath("$.Resources[0].client_id", is("client-admin")));

    accountClientRepo.delete(accountClientAdmin);
    accountClientRepo.delete(accountClientTest);
    clientRepo.delete(clientAdmin);
    clientRepo.delete(clientTest);
  }


  @Test
  @WithMockUser(username = "test", authorities = {"ROLE_USER"})
  void searchFiltersOwnedClientsBeforePagination() throws Exception {
    IamAccount user = accountRepo.findByUsername("test").orElseThrow();
    IamAccount admin = accountRepo.findByUsername("admin").orElseThrow();
    var other = addNewClientFor(user, buildNewClient("alpha"));
    var match = addNewClientFor(user, buildNewClient("target-user"));
    var foreign = addNewClientFor(admin, buildNewClient("target-admin"));

    try {
      for (String id : new String[] {user.getUuid(), "me"}) {
        mvc.perform(get("/iam/account/{id}/clients", id).param("search", "target")
          .param("searchType", "name").param("count", "1").param("accountId", admin.getUuid()))
          .andExpect(status().isOk())
          .andExpect(jsonPath("$.totalResults", is(1)))
          .andExpect(jsonPath("$.Resources[0].client_id", is("target-user")));

        mvc.perform(get("/iam/account/{id}/clients", id).param("search", "target")
          .param("searchType", "scope"))
          .andExpect(status().isOk())
          .andExpect(jsonPath("$.Resources", is(empty())));

        mvc.perform(get("/iam/account/{id}/clients", id).param("search", ""))
          .andExpect(status().isOk())
          .andExpect(jsonPath("$.totalResults", is(2)));
      }
    } finally {
      for (var link : new IamAccountClient[] {other, match, foreign}) {
        accountClientRepo.delete(link);
        clientRepo.delete(link.getClient());
      }
    }
  }

  @Test
  void anonymousAccessToMyClientsEndpointFailsTest() throws Exception {
    mvc.perform(get("/iam/account/me/clients")).andDo(print()).andExpect(status().isUnauthorized());
  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void myClientsWorksForAdminsTest() throws Exception {
    getMyClientsWorksForAdmins();
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_ADMIN", "ROLE_USER"})
  void myClientsWorksForAdminsWithTokenTest() throws Exception {
    getMyClientsWorksForAdmins();
  }

  private void getClientsForAccountWorksForAdmins() throws Exception {
    IamAccount testAccount = accountRepo.findByUsername("test").orElseThrow();
    ClientDetailsEntity testClient = buildNewClient("client-test");
    IamAccountClient accountClient = addNewClientFor(testAccount, testClient);

    try {
      mvc.perform(get("/iam/account/{id}/clients", testAccount.getUuid()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.totalResults", is(1)))
        .andExpect(jsonPath("$.Resources", not(empty())))
        .andExpect(jsonPath("$.Resources[0].client_id", is("client-test")));
    } finally {
      accountClientRepo.delete(accountClient);
      clientRepo.delete(testClient);
    }
  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void getClientsForAccountWorksForAdminsTest() throws Exception {
    getClientsForAccountWorksForAdmins();
  }

  @Test
  void anonymousAccessToClientsOwnedByAccountEndpointFailsTest() throws Exception {
    mvc.perform(get("/iam/account/{id}/clients", "VALID_ID"))
      .andDo(print())
      .andExpect(status().isUnauthorized());
  }

  @Test
  @WithMockOAuthUser(user = "test", authorities = {"ROLE_USER"})
  void nonAdminAccessToClientsOwnedByAccountEndpointFailsTest() throws Exception {
    mvc.perform(get("/iam/account/{id}/clients", "VALID_ID"))
      .andDo(print())
      .andExpect(status().isForbidden());
  }

  @Test
  @WithMockUser(username = "test", authorities = {"ROLE_USER"})
  void userAccessToClientsOwnedByUserEndpointSuccessTest() throws Exception {
    IamAccount testAccount = accountRepo.findByUsername("test").orElseThrow();
    mvc.perform(get("/iam/account/{id}/clients", testAccount.getUuid()))
      .andDo(print())
      .andExpect(status().isOk());
  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void searchClientsOfNotExistingUser() throws Exception {
    mvc.perform(get("/iam/account/fakeUuid/clients"))
      .andDo(print())
      .andExpect(status().isNotFound())
      .andExpect(jsonPath("$.error", is("User not found")));
  }
}
