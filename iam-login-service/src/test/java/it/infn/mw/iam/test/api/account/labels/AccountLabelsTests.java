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
package it.infn.mw.iam.test.api.account.labels;

import static it.infn.mw.iam.api.account.labels.AccountLabelsController.RESOURCE;
import static java.util.Arrays.asList;
import static org.apache.commons.lang.RandomStringUtils.randomAlphabetic;
import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.hasItem;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;

import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultMatcher;
import org.springframework.transaction.annotation.Transactional;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.Lists;

import it.infn.mw.iam.IamLoginService;
import it.infn.mw.iam.api.common.LabelDTO;
import it.infn.mw.iam.persistence.repository.IamAccountRepository;
import it.infn.mw.iam.test.core.CoreControllerTestSupport;
import it.infn.mw.iam.test.oauth.scope.StructuredScopeTestSupportConstants;
import it.infn.mw.iam.test.util.WithAnonymousUser;
import it.infn.mw.iam.test.util.WithMockOAuthUser;
import it.infn.mw.iam.test.util.oauth.SecurityContextUtils;

@SpringBootTest(classes = {IamLoginService.class, CoreControllerTestSupport.class},
    webEnvironment = WebEnvironment.MOCK)
@AutoConfigureMockMvc
@Transactional
class AccountLabelsTests implements StructuredScopeTestSupportConstants {

  static final String RANDOM_UUID = UUID.randomUUID().toString();

  static final String LABEL_PREFIX = "indigo-iam.github.io";
  static final String LABEL_NAME = "example.label";
  static final String LABEL_VALUE = "example-label-value";

  static final ResultMatcher ACCOUNT_NOT_FOUND_ERROR_MESSAGE =
      jsonPath("$.error", containsString("Account not found"));

  static final String EXPECTED_ACCOUNT_NOT_FOUND = "Expected account not found";

  static final LabelDTO TEST_LABEL =
      LabelDTO.builder().prefix(LABEL_PREFIX).name(LABEL_NAME).value(LABEL_VALUE).build();

  @Autowired
  IamAccountRepository repo;

  @Autowired
  ObjectMapper mapper;

  @Autowired
  SecurityContextUtils context;

  @Autowired
  MockMvc mvc;

  @BeforeEach
  void setup() {
    context.cleanupSecurityContext();
  }

  private Supplier<AssertionError> assertionError(String message) {
    return () -> new AssertionError(message);
  }

  @Test
  @WithAnonymousUser
  void managingLabelsRequiresAuthenticatedUser() throws Exception {

    mvc.perform(get(RESOURCE, TEST_100_USER_UUID)).andExpect(UNAUTHORIZED);

    mvc
      .perform(put(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(TEST_LABEL)))
      .andExpect(UNAUTHORIZED);

    mvc
      .perform(
          delete(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader()).param("name", LABEL_NAME))
      .andExpect(UNAUTHORIZED);
  }

  @Test
  @WithMockUser(username = "test", roles = "USER")
  void aUserCanListHisLabels() throws Exception {
    mvc.perform(get(RESOURCE, TEST_UUID)).andExpect(OK);
  }

  @Test
  @WithMockUser(username = "gm", roles = "GM:" + ANALYSIS_GROUP_UUID)
  void groupManagerCanListLabelsOfUsersInManagedGroups() throws Exception {
    mvc.perform(get(RESOURCE, TEST_UUID)).andExpect(OK);
  }

  @Test
  @WithMockUser(username = "gm", roles = "GM:" + TEST_001_GROUP_UUID)
  void groupManagerCannotListAttributesOfUsersInUnmanagedGroups() throws Exception {
    mvc.perform(get(RESOURCE, TEST_UUID)).andExpect(FORBIDDEN);
  }

  @Test
  @WithMockUser(username = "test", roles = "USER")
  void managingLabelsRequiresPrivilegedUser() throws Exception {

    mvc.perform(get(RESOURCE, TEST_100_USER_UUID)).andExpect(FORBIDDEN);

    mvc
      .perform(put(RESOURCE, TEST_100_USER_UUID).contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(TEST_LABEL)))
      .andExpect(FORBIDDEN);

    mvc.perform(delete(RESOURCE, TEST_100_USER_UUID).param("name", LABEL_NAME))
      .andExpect(FORBIDDEN);
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void gettingLabelsWorksForAdminUser() throws Exception {
    gettingLabelsWorks();
  }

  @Test
  @WithMockUser(username = "test", roles = "READER")
  void gettingLabelsWorksForReaderUser() throws Exception {
    gettingLabelsWorks();
  }

  private void gettingLabelsWorks() throws Exception {

    mvc.perform(get(RESOURCE, TEST_100_USER_UUID)).andExpect(OK);

    mvc.perform(get(RESOURCE, TEST_100_USER_UUID))
      .andExpect(OK)
      .andExpect(jsonPath("$").isArray())
      .andExpect(jsonPath("$").isEmpty());
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void setLabelWorks() throws Exception {

    mvc
      .perform(put(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(TEST_LABEL)))
      .andExpect(OK);

    mvc.perform(get(RESOURCE, TEST_100_USER_UUID))
      .andExpect(OK)
      .andExpect(jsonPath("$").isArray())
      .andExpect(jsonPath("$[0].prefix", is(TEST_LABEL.getPrefix())))
      .andExpect(jsonPath("$[0].name", is(TEST_LABEL.getName())))
      .andExpect(jsonPath("$[0].value", is(TEST_LABEL.getValue())));

    // No value
    LabelDTO label = LabelDTO.builder().prefix(LABEL_PREFIX).name(LABEL_NAME).build();

    mvc
      .perform(put(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(label)))
      .andExpect(OK);

    mvc.perform(get(RESOURCE, TEST_100_USER_UUID))
      .andExpect(OK)
      .andExpect(jsonPath("$").isArray())
      .andExpect(jsonPath("$", hasSize(1)))
      .andExpect(jsonPath("$[0].prefix", is(label.getPrefix())))
      .andExpect(jsonPath("$[0].name", is(label.getName())))
      .andExpect(jsonPath("$[0].value").doesNotExist());
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = "ROLE_ADMIN", scopes = "iam:admin.write")
  void setAndDeleteLabelWorksWithScope() throws Exception {

    mvc
      .perform(put(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(TEST_LABEL)))
      .andExpect(OK);

    mvc
      .perform(delete(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
        .param("name", TEST_LABEL.getName())
        .param("prefix", TEST_LABEL.getPrefix()))
      .andExpect(NO_CONTENT);
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = "ROLE_ADMIN")
  void setLabelDoesNotWork() throws Exception {

    mvc
      .perform(put(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(TEST_LABEL)))
      .andExpect(FORBIDDEN);
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void deleteLabelWorks() throws Exception {

    LabelDTO unqualified = LabelDTO.builder().name(LABEL_NAME).build();

    mvc
      .perform(put(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(TEST_LABEL)))
      .andExpect(OK);

    mvc
      .perform(put(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(unqualified)))
      .andExpect(OK);

    String response = mvc.perform(get(RESOURCE, TEST_100_USER_UUID))
      .andExpect(OK)
      .andExpect(jsonPath("$").isArray())
      .andExpect(jsonPath("$", hasSize(2)))
      .andReturn()
      .getResponse()
      .getContentAsString();

    List<LabelDTO> results = mapper.readValue(response, LIST_OF_LABEL_DTO);

    assertThat(results, hasItem(TEST_LABEL));
    assertThat(results, hasItem(unqualified));

    mvc
      .perform(delete(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
        .param("name", unqualified.getName()))
      .andExpect(NO_CONTENT);

    mvc.perform(get(RESOURCE, TEST_100_USER_UUID))
      .andExpect(OK)
      .andExpect(jsonPath("$").isArray())
      .andExpect(jsonPath("$", hasSize(1)))
      .andExpect(jsonPath("$[0].prefix", is(TEST_LABEL.getPrefix())))
      .andExpect(jsonPath("$[0].name", is(TEST_LABEL.getName())))
      .andExpect(jsonPath("$[0].value", is(TEST_LABEL.getValue())));

    mvc
      .perform(delete(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
        .param("name", TEST_LABEL.getName())
        .param("prefix", TEST_LABEL.getPrefix()))
      .andExpect(NO_CONTENT);

    mvc.perform(get(RESOURCE, TEST_100_USER_UUID))
      .andExpect(OK)
      .andExpect(jsonPath("$").isArray())
      .andExpect(jsonPath("$", hasSize(0)));
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = "ROLE_ADMIN")
  void deleteLabelDoesNotWork() throws Exception {

    mvc
      .perform(put(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(TEST_LABEL)))
      .andExpect(FORBIDDEN);
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void nonExistingResourceHandledCorrectly() throws Exception {
    mvc.perform(get(RESOURCE, RANDOM_UUID))
      .andExpect(NOT_FOUND)
      .andExpect(ACCOUNT_NOT_FOUND_ERROR_MESSAGE);

    mvc
      .perform(put(RESOURCE, RANDOM_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(TEST_LABEL)))
      .andExpect(NOT_FOUND)
      .andExpect(ACCOUNT_NOT_FOUND_ERROR_MESSAGE);

    mvc
      .perform(delete(RESOURCE, RANDOM_UUID).with(csrf().asHeader())
        .param("name", TEST_LABEL.getName())
        .param("prefix", TEST_LABEL.getPrefix()))
      .andExpect(NOT_FOUND)
      .andExpect(ACCOUNT_NOT_FOUND_ERROR_MESSAGE);
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void multipleLabelsHandledCorrectly() throws Exception {
    List<LabelDTO> labels = Lists.newArrayList();

    for (int i = 0; i < 10; i++) {
      labels
        .add(LabelDTO.builder().prefix(LABEL_PREFIX).name("name." + i).value("value." + i).build());
    }

    for (LabelDTO l : labels) {
      mvc
        .perform(put(RESOURCE, TEST_100_USER_UUID).with(csrf().asHeader())
          .contentType(APPLICATION_JSON)
          .content(mapper.writeValueAsString(l)))
        .andExpect(OK);

      mvc
        .perform(put(RESOURCE, TEST_UUID).with(csrf().asHeader())
          .contentType(APPLICATION_JSON)
          .content(mapper.writeValueAsString(l)))
        .andExpect(OK);
    }

    for (String uuid : asList(TEST_100_USER_UUID, TEST_UUID)) {
      String resultString = mvc.perform(get(RESOURCE, uuid))
        .andExpect(OK)
        .andExpect(jsonPath("$").isArray())
        .andExpect(jsonPath("$", hasSize(10)))
        .andReturn()
        .getResponse()
        .getContentAsString();

      List<LabelDTO> results = mapper.readValue(resultString, LIST_OF_LABEL_DTO);
      labels.forEach(l -> assertThat(results, hasItem(l)));
    }

    repo.delete(repo.findByUuid(TEST_100_USER_UUID)
      .orElseThrow(assertionError(EXPECTED_ACCOUNT_NOT_FOUND)));

    mvc.perform(get(RESOURCE, TEST_100_USER_UUID))
      .andExpect(NOT_FOUND)
      .andExpect(ACCOUNT_NOT_FOUND_ERROR_MESSAGE);

    String resultString = mvc.perform(get(RESOURCE, TEST_UUID))
      .andExpect(OK)
      .andExpect(jsonPath("$").isArray())
      .andExpect(jsonPath("$", hasSize(10)))
      .andReturn()
      .getResponse()
      .getContentAsString();

    List<LabelDTO> results = mapper.readValue(resultString, LIST_OF_LABEL_DTO);
    labels.forEach(l -> assertThat(results, hasItem(l)));

  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void labelValidationTests() throws Exception {

    final String[] SOME_INVALID_PREFIXES = {"aword", "-starts-with-dash.com", "ends-with-dash-.com",
        "contains_underscore.org", "contains/slashes.org", "carriage\nreturn", "another\rreturn"};

    for (String p : SOME_INVALID_PREFIXES) {
      LabelDTO l = LabelDTO.builder().prefix(p).value(LABEL_VALUE).name(LABEL_NAME).build();
      mvc
        .perform(put(RESOURCE, TEST_001_GROUP_UUID).with(csrf().asHeader())
          .contentType(APPLICATION_JSON)
          .content(mapper.writeValueAsString(l)))
        .andExpect(BAD_REQUEST)
        .andExpect(INVALID_PREFIX_ERROR_MESSAGE);
    }

    LabelDTO noNameLabel = LabelDTO.builder().prefix(LABEL_PREFIX).build();

    mvc
      .perform(put(RESOURCE, TEST_001_GROUP_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(noNameLabel)))
      .andExpect(BAD_REQUEST)
      .andExpect(NAME_REQUIRED_ERROR_MESSAGE);

    final String SOME_INVALID_NAMES[] =
        {"-pippo", "/ciccio/paglia", ".starts-with-dot", "carriage\nreturn", "another\rreturn"};

    for (String in : SOME_INVALID_NAMES) {
      LabelDTO invalidNameLabel = LabelDTO.builder().prefix(LABEL_PREFIX).name(in).build();
      mvc
        .perform(put(RESOURCE, TEST_001_GROUP_UUID).with(csrf().asHeader())
          .contentType(APPLICATION_JSON)
          .content(mapper.writeValueAsString(invalidNameLabel)))
        .andExpect(BAD_REQUEST)
        .andExpect(INVALID_NAME_ERROR_MESSAGE);
    }

    final String SOME_INVALID_VALUES[] = {"carriage\nreturn", "another\rreturn"};

    for (String v : SOME_INVALID_VALUES) {
      LabelDTO invalidNameLabel =
          LabelDTO.builder().prefix(LABEL_PREFIX).name(LABEL_NAME).value(v).build();
      mvc
        .perform(put(RESOURCE, TEST_001_GROUP_UUID).with(csrf().asHeader())
          .contentType(APPLICATION_JSON)
          .content(mapper.writeValueAsString(invalidNameLabel)))
        .andExpect(BAD_REQUEST)
        .andExpect(INVALID_VALUE_ERROR_MESSAGE);
    }

    LabelDTO longNameLabel =
        LabelDTO.builder().prefix(LABEL_PREFIX).name(randomAlphabetic(65)).build();

    mvc
      .perform(put(RESOURCE, TEST_001_GROUP_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(longNameLabel)))
      .andExpect(BAD_REQUEST)
      .andExpect(NAME_TOO_LONG_ERROR_MESSAGE);


    LabelDTO longValueLabel = LabelDTO.builder()
      .prefix(LABEL_PREFIX)
      .name(LABEL_NAME)
      .value(randomAlphabetic(257))
      .build();

    mvc
      .perform(put(RESOURCE, TEST_001_GROUP_UUID).with(csrf().asHeader())
        .contentType(APPLICATION_JSON)
        .content(mapper.writeValueAsString(longValueLabel)))
      .andExpect(BAD_REQUEST)
      .andExpect(VALUE_TOO_LONG_ERROR_MESSAGE);

  }
}
