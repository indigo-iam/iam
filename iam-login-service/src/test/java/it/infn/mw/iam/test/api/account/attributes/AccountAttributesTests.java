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
package it.infn.mw.iam.test.api.account.attributes;

import static java.lang.String.format;
import static java.util.Arrays.asList;
import static org.apache.commons.lang.RandomStringUtils.randomAlphabetic;
import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.equalTo;
import static org.hamcrest.CoreMatchers.hasItem;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.nullValue;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultMatcher;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.Lists;

import it.infn.mw.iam.api.common.AttributeDTO;
import it.infn.mw.iam.persistence.model.IamAccount;
import it.infn.mw.iam.persistence.repository.IamAccountRepository;
import it.infn.mw.iam.test.util.WithAnonymousUser;
import it.infn.mw.iam.test.util.WithMockOAuthUser;
import it.infn.mw.iam.test.util.annotation.IamMockMvcIntegrationTest;
import it.infn.mw.iam.test.util.oauth.MockOAuth2Filter;


@ExtendWith(SpringExtension.class)
@IamMockMvcIntegrationTest
public class AccountAttributesTests {

  public static final ResultMatcher OK = status().isOk();
  public static final ResultMatcher NO_CONTENT = status().isNoContent();
  public static final ResultMatcher UNAUTHORIZED = status().isUnauthorized();
  public static final ResultMatcher FORBIDDEN = status().isForbidden();
  public static final ResultMatcher NOT_FOUND = status().isNotFound();
  public static final ResultMatcher BAD_REQUEST = status().isBadRequest();

  public static final String TEST_USER = "test";
  public static final String TEST_100_USER = "test_100";

  public static final String ANALYSIS_GROUP_UUID = "6a384bcd-d4b3-4b7f-a2fe-7d897ada0dd1";
  public static final String TEST_001_GROUP_UUID = "c617d586-54e6-411d-8e38-649677980001";

  public static final String EXPECTED_USER_NOT_FOUND = "Expected user not found";
  public static final String ACCOUNT_NOT_FOUND = "Account not found";

  public static final String ACCOUNT_ATTR_URL_TEMPLATE = "/iam/account/{id}/attributes";

  public static final String ATTR_NAME = "attr.example";
  public static final String ATTR_VALUE = "somevalue";

  public static final String ATTR_NAME_TEMPLATE = "attr.name.%d";
  public static final String ATTR_VALUE_TEMPLATE = "attr.value.%d";

  public static final TypeReference<List<AttributeDTO>> LIST_OF_ATTRIBUTE_DTO =
      new TypeReference<List<AttributeDTO>>() {};

  @Autowired
  private IamAccountRepository repo;

  @Autowired
  private MockMvc mvc;

  @Autowired
  private MockOAuth2Filter mockOAuth2Filter;

  @Autowired
  private ObjectMapper mapper;

  @BeforeEach
  void setup() {
    mockOAuth2Filter.cleanupSecurityContext();
  }

  @AfterEach
  void cleanupOAuthUser() {
    mockOAuth2Filter.cleanupSecurityContext();
  }

  private Supplier<AssertionError> assertionError(String message) {
    return () -> new AssertionError(message);
  }

  @Test
  @WithAnonymousUser
  void managingAttributesRequiresAuthenticatedUser() throws Exception {

    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));


    final String UUID = testAccount.getUuid();

    mvc.perform(get(ACCOUNT_ATTR_URL_TEMPLATE, UUID)).andExpect(UNAUTHORIZED);

    AttributeDTO attr = new AttributeDTO(ATTR_NAME, ATTR_VALUE);

    mvc
      .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(attr)))
      .andExpect(UNAUTHORIZED);

    mvc
      .perform(
          delete(ACCOUNT_ATTR_URL_TEMPLATE, UUID).with(csrf().asHeader()).param("name", ATTR_NAME))
      .andExpect(UNAUTHORIZED);
  }

  @Test
  @WithMockUser(username = "test", roles = "USER")
  void aUserCanListHisAttributes() throws Exception {
    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    mvc.perform(get(ACCOUNT_ATTR_URL_TEMPLATE, testAccount.getUuid())).andExpect(OK);
  }

  @Test
  @WithMockUser(username = "gm", roles = "GM:" + ANALYSIS_GROUP_UUID)
  void groupManagerCanListAttributesOfUsersInManagedGroups() throws Exception {
    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    mvc.perform(get(ACCOUNT_ATTR_URL_TEMPLATE, testAccount.getUuid())).andExpect(OK);
  }

  @Test
  @WithMockUser(username = "gm", roles = "GM:" + TEST_001_GROUP_UUID)
  void groupManagerCannotListAttributesOfUsersInUnmanagedGroups() throws Exception {
    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    mvc.perform(get(ACCOUNT_ATTR_URL_TEMPLATE, testAccount.getUuid())).andExpect(FORBIDDEN);
  }

  @Test
  @WithMockUser(username = "test", roles = "USER")
  void managingAttributesRequiresPrivilegedUser() throws Exception {
    IamAccount testAccount =
        repo.findByUsername(TEST_100_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    final String UUID = testAccount.getUuid();

    mvc.perform(get(ACCOUNT_ATTR_URL_TEMPLATE, UUID)).andExpect(FORBIDDEN);

    AttributeDTO attr = new AttributeDTO(ATTR_NAME, ATTR_VALUE);

    mvc
      .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, UUID).contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(attr)))
      .andExpect(FORBIDDEN);

    mvc.perform(delete(ACCOUNT_ATTR_URL_TEMPLATE, UUID).param("name", ATTR_NAME))
      .andExpect(FORBIDDEN);
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void gettingAttributesWorksForAdminUser() throws Exception {
    gettingAttributesWorks();
  }

  @Test
  @WithMockUser(username = "test", roles = "READER")
  void gettingAttributesWorksForReaderUser() throws Exception {
    gettingAttributesWorks();
  }

  public void gettingAttributesWorks() throws Exception {
    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));


    final String UUID = testAccount.getUuid();

    mvc.perform(get(ACCOUNT_ATTR_URL_TEMPLATE, UUID)).andExpect(OK);

    mvc.perform(get(ACCOUNT_ATTR_URL_TEMPLATE, UUID))
      .andExpect(OK)
      .andExpect(jsonPath("$").isArray())
      .andExpect(jsonPath("$").isEmpty());
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void setAttributeWorks() throws Exception {

    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    final String UUID = testAccount.getUuid();

    AttributeDTO attr = new AttributeDTO(ATTR_NAME, ATTR_VALUE);

    mvc
      .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(attr)))
      .andExpect(OK);

    mvc.perform(get(ACCOUNT_ATTR_URL_TEMPLATE, UUID))
      .andExpect(OK)
      .andExpect(jsonPath("$").isArray())
      .andExpect(jsonPath("$[0].name", is(ATTR_NAME)))
      .andExpect(jsonPath("$[0].value", is(ATTR_VALUE)));

    attr = new AttributeDTO(ATTR_NAME, null);

    mvc
      .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(attr)))
      .andExpect(OK);

    mvc.perform(get(ACCOUNT_ATTR_URL_TEMPLATE, UUID))
      .andExpect(OK)
      .andExpect(jsonPath("$").isArray())
      .andExpect(jsonPath("$", hasSize(1)))
      .andExpect(jsonPath("$[0].name", is(ATTR_NAME)))
      .andExpect(jsonPath("$[0].value", nullValue()));
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = "ROLE_ADMIN")
  void setAttributeDoesNotWork() throws Exception {

    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    final String UUID = testAccount.getUuid();

    AttributeDTO attr = new AttributeDTO(ATTR_NAME, ATTR_VALUE);

    mvc
      .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(attr)))
      .andExpect(FORBIDDEN)
      .andExpect(jsonPath("$.error", equalTo("access_denied")))
      .andExpect(jsonPath("$.error_description", equalTo("Access is denied")));
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = "ROLE_ADMIN", scopes = "iam:admin.write")
  void setAttributeWorksWithCorrectScope() throws Exception {

    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    final String UUID = testAccount.getUuid();

    AttributeDTO attr = new AttributeDTO(ATTR_NAME, ATTR_VALUE);

    mvc
      .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(attr)))
      .andExpect(OK);
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void deleteAttributeWorks() throws Exception {
    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    final String UUID = testAccount.getUuid();

    AttributeDTO attr = new AttributeDTO(ATTR_NAME, ATTR_VALUE);

    mvc
      .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(attr)))
      .andExpect(OK);

    mvc
      .perform(
          delete(ACCOUNT_ATTR_URL_TEMPLATE, UUID).with(csrf().asHeader()).param("name", ATTR_NAME))
      .andExpect(NO_CONTENT);

    // A delete succeeds even if the attribute isn't there
    mvc
      .perform(
          delete(ACCOUNT_ATTR_URL_TEMPLATE, UUID).with(csrf().asHeader()).param("name", ATTR_NAME))
      .andExpect(NO_CONTENT);
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = "ROLE_ADMIN")
  void deleteAttributeDoesNotWork() throws Exception {
    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    final String UUID = testAccount.getUuid();

    AttributeDTO attr = new AttributeDTO(ATTR_NAME, ATTR_VALUE);

    mvc
      .perform(delete(ACCOUNT_ATTR_URL_TEMPLATE, UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(attr)))
      .andExpect(FORBIDDEN)
      .andExpect(jsonPath("$.error", equalTo("access_denied")))
      .andExpect(jsonPath("$.error_description", equalTo("Access is denied")));
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void nonExistingAccountIsHandledCorrectly() throws Exception {
    String randomUuid = UUID.randomUUID().toString();
    AttributeDTO attr = new AttributeDTO(ATTR_NAME, ATTR_VALUE);

    final ResultMatcher accountNotFound = jsonPath("$.error", containsString(ACCOUNT_NOT_FOUND));

    mvc.perform(get(ACCOUNT_ATTR_URL_TEMPLATE, randomUuid))
      .andExpect(NOT_FOUND)
      .andExpect(accountNotFound);

    mvc
      .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, randomUuid).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(attr)))
      .andExpect(NOT_FOUND)
      .andExpect(accountNotFound);

    mvc
      .perform(delete(ACCOUNT_ATTR_URL_TEMPLATE, randomUuid).with(csrf().asHeader())
        .param("name", ATTR_NAME))
      .andExpect(NOT_FOUND)
      .andExpect(accountNotFound);
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void multiAttributeSetTest() throws Exception {

    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    IamAccount test100Account =
        repo.findByUsername(TEST_100_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    final String TEST_UUID = testAccount.getUuid();

    final String TEST_100_UUID = test100Account.getUuid();

    List<AttributeDTO> attrs = Lists.newArrayList();

    for (int i = 0; i < 10; i++) {
      attrs.add(new AttributeDTO(format(ATTR_NAME_TEMPLATE, i), format(ATTR_VALUE_TEMPLATE, i)));
    }

    for (AttributeDTO a : attrs) {
      mvc
        .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, TEST_UUID).with(csrf().asHeader())
          .contentType(APPLICATION_JSON)
          .content(mapper.writeValueAsString(a)))
        .andExpect(OK);

      mvc
        .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, TEST_100_UUID).with(csrf().asHeader())
          .contentType(APPLICATION_JSON)
          .content(mapper.writeValueAsString(a)))
        .andExpect(OK);
    }


    for (String uuid : asList(TEST_UUID, TEST_100_UUID)) {
      String resultString = mvc.perform(get(ACCOUNT_ATTR_URL_TEMPLATE, uuid))
        .andExpect(OK)
        .andExpect(jsonPath("$").isArray())
        .andExpect(jsonPath("$", hasSize(10)))
        .andReturn()
        .getResponse()
        .getContentAsString();

      List<AttributeDTO> results = mapper.readValue(resultString, LIST_OF_ATTRIBUTE_DTO);
      attrs.forEach(a -> assertThat(results, hasItem(a)));
    }
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void attributeValidationTests() throws Exception {

    IamAccount testAccount =
        repo.findByUsername(TEST_USER).orElseThrow(assertionError(EXPECTED_USER_NOT_FOUND));

    final String TEST_UUID = testAccount.getUuid();

    AttributeDTO noNameAttribute = new AttributeDTO(null, ATTR_VALUE);

    mvc
      .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, TEST_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(noNameAttribute)))
      .andExpect(BAD_REQUEST)
      .andExpect(jsonPath("$.error", containsString("must not be blank")));

    final String SOME_INVALID_NAMES[] =
        {"-pippo", "/ciccio/paglia", ".starts-with-dot", "carriage\nreturn", "another\rreturn"};

    for (String name : SOME_INVALID_NAMES) {
      AttributeDTO invalidAttribute = new AttributeDTO(name, ATTR_VALUE);
      mvc
        .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, TEST_UUID).with(csrf().asHeader())
          .contentType(APPLICATION_JSON)
          .content(mapper.writeValueAsString(invalidAttribute)))
        .andExpect(BAD_REQUEST)
        .andExpect(jsonPath("$.error", containsString("invalid name (does not match with regexp")));
    }

    final String SOME_INVALID_VALES[] = {"carriage\nreturn", "another\rreturn"};

    for (String value : SOME_INVALID_VALES) {
      AttributeDTO invalidAttribute = new AttributeDTO(ATTR_NAME, value);
      mvc
        .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, TEST_UUID).with(csrf().asHeader())
          .contentType(APPLICATION_JSON)
          .content(mapper.writeValueAsString(invalidAttribute)))
        .andExpect(BAD_REQUEST)
        .andExpect(jsonPath("$.error",
            containsString("The string must not contain any new line or carriage return")));
    }

    AttributeDTO longNameAttribute = new AttributeDTO(randomAlphabetic(65), ATTR_VALUE);

    mvc
      .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, TEST_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(longNameAttribute)))
      .andExpect(BAD_REQUEST)
      .andExpect(jsonPath("$.error", containsString("name cannot be longer than 64 chars")));


    AttributeDTO longValueAttribute = new AttributeDTO(ATTR_NAME, randomAlphabetic(257));

    mvc
      .perform(put(ACCOUNT_ATTR_URL_TEMPLATE, TEST_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(longValueAttribute)))
      .andExpect(BAD_REQUEST)
      .andExpect(jsonPath("$.error", containsString("value cannot be longer than 256 chars")));
  }
}
