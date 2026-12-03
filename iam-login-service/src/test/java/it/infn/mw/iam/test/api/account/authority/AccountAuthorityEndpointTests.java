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
package it.infn.mw.iam.test.api.account.authority;

import static java.lang.String.format;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED_VALUE;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.servlet.MockMvc;

import it.infn.mw.iam.persistence.repository.IamAccountRepository;
import it.infn.mw.iam.persistence.repository.IamAuthoritiesRepository;
import it.infn.mw.iam.test.util.WithMockOAuthUser;
import it.infn.mw.iam.test.util.annotation.IamMockMvcIntegrationTest;
import it.infn.mw.iam.test.util.oauth.MockOAuth2Filter;

@ExtendWith(SpringExtension.class)
@IamMockMvcIntegrationTest
class AccountAuthorityEndpointTests {

  private static final String TEST_100 = "test_100";
  private static final String TEST_100_UUID = "f2ce8cb2-a1db-4884-9ef0-d8842cc02b4a";

  private static final String INVALID_USER_UUID = "6cbc791d-561c-43c3-af31-dd89f41e3b29";

  private static final String ROLE_USER = "ROLE_USER";
  private static final String ROLE_ADMIN = "ROLE_ADMIN";

  public static final String ANALYSIS_GROUP_UUID = "6a384bcd-d4b3-4b7f-a2fe-7d897ada0dd1";
  public static final String TEST_001_GROUP_UUID = "c617d586-54e6-411d-8e38-649677980001";

  @Autowired
  private IamAccountRepository iamAccountRepo;

  @Autowired
  private IamAuthoritiesRepository iamAuthoritiesRepo;

  @Autowired
  private MockMvc mvc;

  @Autowired
  private MockOAuth2Filter mockOAuth2Filter;

  @BeforeEach
  void setup() {
    mockOAuth2Filter.cleanupSecurityContext();
  }

  @AfterEach
  void cleanupOAuthUser() {
    mockOAuth2Filter.cleanupSecurityContext();
  }

  private void addUserAuthority(String userId, String authority) {
    iamAuthoritiesRepo.findByAuthority(authority)
      .ifPresent(auth -> iamAccountRepo.findByUuid(userId).ifPresent(a -> {
        a.getAuthorities().add(auth);
        iamAccountRepo.save(a);
      }));
  }

  private void removeUserAuthority(String userId, String authority) {
    iamAuthoritiesRepo.findByAuthority(authority)
      .ifPresent(auth -> iamAccountRepo.findByUuid(userId).ifPresent(a -> {
        a.getAuthorities().remove(auth);
        iamAccountRepo.save(a);
      }));
  }

  @Test
  void anonymousAccessToAuthorityEndpointFails() throws Exception {
    mvc.perform(get("/iam/account/{id}/authorities", TEST_100_UUID))
      .andDo(print())
      .andExpect(status().isUnauthorized());

    mvc
      .perform(post("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", "ROLE_ADMIN")
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isUnauthorized());


    mvc
      .perform(delete("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", "ROLE_USER")
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isUnauthorized());
  }

  @Test
  @WithMockUser("test")
  void unprivilegedAccessToAuthorityEndpointFails() throws Exception {
    mvc.perform(get("/iam/account/{id}/authorities", TEST_100_UUID))
      .andDo(print())
      .andExpect(status().isForbidden());

    mvc
      .perform(post("/iam/account/{id}/authorities", TEST_100_UUID).param("authority", "ROLE_ADMIN")
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isForbidden());

    mvc
      .perform(
          delete("/iam/account/{id}/authorities", TEST_100_UUID).param("authority", "ROLE_USER")
            .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isForbidden());
  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void getAuthoritiesWorks() throws Exception {
    mvc.perform(get("/iam/account/{id}/authorities", TEST_100_UUID))
      .andDo(print())
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.authorities", not(empty())))
      .andExpect(jsonPath("$.authorities", contains("ROLE_USER")));
  }

  @Test
  @WithMockUser(username = "test", roles = "READER")
  void getAuthoritiesWorksForReader() throws Exception {
    mvc.perform(get("/iam/account/{id}/authorities", TEST_100_UUID))
      .andDo(print())
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.authorities", not(empty())))
      .andExpect(jsonPath("$.authorities", contains("ROLE_USER")));
  }

  @Test
  @WithMockUser(username = "gm", roles = "GM:" + ANALYSIS_GROUP_UUID)
  void groupManagerCanGetAuthoritiesOfUserInManagedGroup() throws Exception {
    mvc.perform(get("/iam/account/{id}/authorities", TEST_100_UUID))
      .andDo(print())
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.authorities", not(empty())))
      .andExpect(jsonPath("$.authorities", contains("ROLE_USER")));
  }

  @Test
  @WithMockUser(username = "gm", roles = "GM:" + TEST_001_GROUP_UUID)
  void groupManagerCannotGetAuthoritiesOfUserInUnmanagedGroup() throws Exception {
    mvc.perform(get("/iam/account/{id}/authorities", TEST_100_UUID))
      .andDo(print())
      .andExpect(status().isForbidden());
  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void getMeAuthoritiesWorks() throws Exception {
    mvc.perform(get("/iam/me/authorities"))
      .andDo(print())
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.authorities", not(empty())))
      .andExpect(jsonPath("$.authorities", contains("ROLE_USER", "ROLE_ADMIN")));
  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void AddInvalidAuthorityFails() throws Exception {

    String invalidAuthority = "CICCIO_PAGLIA";
    String expectedErrorMessage = String.format("Invalid authority: '%s'", invalidAuthority);

    mvc
      .perform(post("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", invalidAuthority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isBadRequest())
      .andExpect(jsonPath("$.error", equalTo(expectedErrorMessage)));

  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void AddEmptyAuthorityFails() throws Exception {

    String invalidAuthority = "";
    String expectedErrorMessage = "Authority cannot be an empty string";

    mvc
      .perform(post("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", invalidAuthority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isBadRequest())
      .andExpect(jsonPath("$.error", equalTo(expectedErrorMessage)));

  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void AddSuperLongAuthorityFails() throws Exception {

    StringBuilder sb = new StringBuilder();

    for (int i = 0; i < 255; i++) {
      sb.append("A");
    }

    String invalidAuthority = sb.toString();
    String expectedErrorMessage = "Invalid authority size";

    mvc
      .perform(post("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", invalidAuthority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isBadRequest())
      .andExpect(jsonPath("$.error", equalTo(expectedErrorMessage)));

  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void AddAlreadyBoundAuthorityGetsBadRequest() throws Exception {

    String alreadyBoundAuthority = "ROLE_USER";
    String expectedErrorMessage = String.format("Authority '%s' is already bound to user '%s' (%s)",
        alreadyBoundAuthority, TEST_100, TEST_100_UUID);

    mvc
      .perform(post("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", "ROLE_USER")
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isBadRequest())
      .andExpect(jsonPath("$.error", equalTo(expectedErrorMessage)));
  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void AddAuthorityWorks() throws Exception {

    String authority = ROLE_ADMIN;

    mvc.perform(get("/iam/account/{id}/authorities", TEST_100_UUID))
      .andDo(print())
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.authorities", contains(ROLE_USER)));

    mvc
      .perform(post("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", authority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isOk());

    mvc.perform(get("/iam/account/{id}/authorities", TEST_100_UUID))
      .andDo(print())
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.authorities", hasSize(2)))
      .andExpect(jsonPath("$.authorities", containsInAnyOrder(ROLE_USER, ROLE_ADMIN)));


    // remove
    removeUserAuthority(TEST_100_UUID, ROLE_ADMIN);

  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = "ROLE_ADMIN", scopes = "iam:admin.write")
  void AddAuthorityWorkWithCorrectScope() throws Exception {

    String authority = ROLE_ADMIN;

    mvc
      .perform(post("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", authority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isOk());

    // remove
    removeUserAuthority(TEST_100_UUID, ROLE_ADMIN);
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = "ROLE_ADMIN")
  void AddAuthorityDoesNotWork() throws Exception {

    String authority = ROLE_ADMIN;

    mvc
      .perform(post("/iam/account/{id}/authorities", TEST_100_UUID).param("authority", authority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isForbidden());
  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void DeleteAuthorityWorks() throws Exception {

    String authority = "ROLE_USER";

    mvc
      .perform(delete("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", authority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isOk());

    mvc.perform(get("/iam/account/{id}/authorities", TEST_100_UUID))
      .andDo(print())
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.authorities", empty()));


    // Readd authority
    addUserAuthority(TEST_100_UUID, ROLE_USER);

  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = "ROLE_ADMIN", scopes = "iam:admin.write")
  void DeleteAuthorityWorkWithCorrectScope() throws Exception {

    String authority = "ROLE_USER";

    mvc
      .perform(delete("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", authority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isOk());

    // Readd authority
    addUserAuthority(TEST_100_UUID, ROLE_USER);
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = "ROLE_ADMIN")
  void DeleteAuthorityDoesNotWork() throws Exception {

    String authority = "ROLE_USER";

    mvc
      .perform(delete("/iam/account/{id}/authorities", TEST_100_UUID).param("authority", authority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isForbidden());

  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void DeleteUnboundAuthoritySilentlySucceeds() throws Exception {

    String unboundAuthority = ROLE_ADMIN;

    mvc
      .perform(delete("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", unboundAuthority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isOk());
  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void deleteInvalidAuthorityGetsBadRequest() throws Exception {

    String invalidAuthority = "CICCIO_PAGLIA";
    String expectedErrorMessage = String.format("Invalid authority: '%s'", invalidAuthority);

    mvc
      .perform(delete("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", invalidAuthority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isBadRequest())
      .andExpect(jsonPath("$.error", equalTo(expectedErrorMessage)));
  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void deleteEmptyAuthorityGetsBadRequest() throws Exception {

    String emptyAuthority = "";
    String expectedErrorMessage = "Authority cannot be an empty string";


    mvc
      .perform(delete("/iam/account/{id}/authorities", TEST_100_UUID).with(csrf().asHeader())
        .param("authority", emptyAuthority)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isBadRequest())
      .andExpect(jsonPath("$.error", equalTo(expectedErrorMessage)));
  }

  @Test
  @WithMockUser(username = "admin", roles = {"ADMIN", "USER"})
  void invalidUserIdFailsWithNotFound() throws Exception {

    String expectedErrorMessage = format("No account found for id '%s'", INVALID_USER_UUID);

    mvc.perform(get("/iam/account/{id}/authorities", INVALID_USER_UUID))
      .andDo(print())
      .andExpect(status().isNotFound())
      .andExpect(jsonPath("$.error", equalTo(expectedErrorMessage)));

    mvc
      .perform(post("/iam/account/{id}/authorities", INVALID_USER_UUID).with(csrf().asHeader())
        .param("authority", ROLE_ADMIN)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isNotFound())
      .andExpect(jsonPath("$.error", equalTo(expectedErrorMessage)));

    mvc
      .perform(delete("/iam/account/{id}/authorities", INVALID_USER_UUID).with(csrf().asHeader())
        .param("authority", ROLE_USER)
        .contentType(APPLICATION_FORM_URLENCODED_VALUE))
      .andDo(print())
      .andExpect(status().isNotFound())
      .andExpect(jsonPath("$.error", equalTo(expectedErrorMessage)));

  }

}
