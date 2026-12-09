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
package it.infn.mw.iam.test.oauth.introspection.translation;

import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.hamcrest.Matchers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.servlet.MockMvc;

import com.fasterxml.jackson.databind.ObjectMapper;

import it.infn.mw.iam.api.translation_rule.TranslationRuleDTO;
import it.infn.mw.iam.persistence.repository.TranslationRuleRepository;
import it.infn.mw.iam.test.util.WithMockOAuthUser;
import it.infn.mw.iam.test.util.annotation.IamMockMvcIntegrationTest;
import it.infn.mw.iam.test.util.oauth.MockOAuth2Filter;

@ExtendWith(SpringExtension.class)
@IamMockMvcIntegrationTest
class TranslationRuleApiIntegrationTests {

  private static final String URL = "/iam/translation_rules";

  @Autowired
  ObjectMapper mapper;

  @Autowired
  TranslationRuleRepository ruleRepo;

  @Autowired
  MockOAuth2Filter mockOAuth2Filter;

  @Autowired
  MockMvc mvc;

  @BeforeEach
  void setup() {
    mockOAuth2Filter.cleanupSecurityContext();
    ruleRepo.deleteAll();
  }

  @AfterEach
  void cleanupOAuthUser() {
    mockOAuth2Filter.cleanupSecurityContext();
  }

  private String mapValuesRule(String issuer, String rs, int order) throws Exception {
    TranslationRuleDTO dto = new TranslationRuleDTO();
    dto.setIssuer(issuer);
    dto.setResourceServerId(rs);
    dto.setOperation("MAP_VALUES");
    dto.setExecutionOrder(order);
    dto.setRuleConfig(mapper
      .readTree("{\"source\":{\"claim\":\"groups\",\"values\":{\"old-group\":[\"new-group\"]}},"
          + "\"target\":{\"claim\":\"local_groups\"}}"));
    return mapper.writeValueAsString(dto);
  }

  @Test
  void listRulesRequiresAuthentication() throws Exception {
    mvc.perform(get(URL)).andExpect(status().isUnauthorized());
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"})
  void listRulesForbiddenWithoutReadScope() throws Exception {
    mvc.perform(get(URL)).andExpect(status().isForbidden());
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"},
      scopes = "iam:admin.read")
  void listRulesAllowedWithReadScope() throws Exception {
    mvc.perform(get(URL)).andExpect(status().isOk()).andExpect(jsonPath("$").isArray());
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  void listRulesAllowedForAdminRole() throws Exception {
    mvc.perform(get(URL)).andExpect(status().isOk()).andExpect(jsonPath("$").isArray());
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"},
      scopes = "iam:admin.read")
  void writeRulesForbiddenWithOnlyReadScope() throws Exception {
    mvc
      .perform(post(URL).with(csrf().asHeader())
        .content(mapValuesRule(null, "rs", 10))
        .contentType(APPLICATION_JSON))
      .andExpect(status().isForbidden());
  }

  @Test
  @WithMockUser(username = "user", roles = "USER")
  void writeRulesForbiddenForNonAdminRole() throws Exception {
    mvc
      .perform(post(URL).with(csrf().asHeader())
        .content(mapValuesRule(null, "rs", 10))
        .contentType(APPLICATION_JSON))
      .andExpect(status().isForbidden());
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"},
      scopes = {"iam:admin.read", "iam:admin.write"})
  void createThenListRule() throws Exception {
    mvc
      .perform(post(URL).with(csrf().asHeader())
        .content(mapValuesRule(null, "rs", 10))
        .contentType(APPLICATION_JSON))
      .andExpect(status().isCreated());

    mvc.perform(get(URL))
      .andExpect(status().isOk())
      .andExpect(jsonPath("$").value(Matchers.hasSize(1)))
      .andExpect(jsonPath("$[0].operation").value(equalTo("MAP_VALUES")))
      .andExpect(jsonPath("$[0].resourceServerId").value(equalTo("rs")))
      .andExpect(jsonPath("$[0].executionOrder").value(equalTo(10)))
      .andExpect(jsonPath("$[0].ruleConfig.target.claim").value(equalTo("local_groups")))
      // ISO-8601 local date-time, rendered in the server's zone (e.g. +01:00, or Z for UTC).
      .andExpect(jsonPath("$[0].createdAt").value(matchesPattern(
          "\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{3}(Z|[+-]\\d{2}:\\d{2})")));
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"},
      scopes = {"iam:admin.read", "iam:admin.write"})
  void updateRule() throws Exception {
    mvc
      .perform(post(URL).with(csrf().asHeader())
        .content(mapValuesRule(null, "rs", 10))
        .contentType(APPLICATION_JSON))
      .andExpect(status().isCreated());

    Long id = ruleRepo.findAll().get(0).getId();

    TranslationRuleDTO dto = new TranslationRuleDTO();
    dto.setResourceServerId("rs");
    dto.setOperation("MAP_VALUES");
    dto.setExecutionOrder(20);
    dto.setRuleConfig(mapper.readTree(
        "{\"source\":{\"claim\":\"groups\",\"values\":{\"a\":[\"b\"]}},\"target\":{\"claim\":\"local_groups\"}}"));

    mvc
      .perform(put(URL + "/" + id).with(csrf().asHeader())
        .content(mapper.writeValueAsString(dto))
        .contentType(APPLICATION_JSON))
      .andExpect(status().isNoContent());

    mvc.perform(get(URL + "/" + id))
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.executionOrder").value(equalTo(20)));
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"},
      scopes = {"iam:admin.read", "iam:admin.write"})
  void deleteRule() throws Exception {
    mvc
      .perform(post(URL).with(csrf().asHeader())
        .content(mapValuesRule(null, "rs", 10))
        .contentType(APPLICATION_JSON))
      .andExpect(status().isCreated());

    Long id = ruleRepo.findAll().get(0).getId();

    mvc.perform(delete(URL + "/" + id).with(csrf().asHeader())).andExpect(status().isNoContent());

    mvc.perform(get(URL + "/" + id)).andExpect(status().isNotFound());
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"},
      scopes = "iam:admin.read")
  void getNonExistingRuleReturnsNotFound() throws Exception {
    mvc.perform(get(URL + "/9999")).andExpect(status().isNotFound());
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"},
      scopes = "iam:admin.write")
  void createRuleWithUnsupportedOperationIsRejected() throws Exception {
    TranslationRuleDTO dto = new TranslationRuleDTO();
    dto.setResourceServerId("rs");
    dto.setOperation("RENAME_CLAIM");
    dto.setExecutionOrder(10);
    dto.setRuleConfig(mapper.readTree("{\"source\":{\"claim\":\"groups\"}}"));

    mvc
      .perform(post(URL).with(csrf().asHeader())
        .content(mapper.writeValueAsString(dto))
        .contentType(APPLICATION_JSON))
      .andExpect(status().isBadRequest())
      .andExpect(jsonPath("$.error").value(startsWith("Operation not supported")));
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"},
      scopes = "iam:admin.write")
  void createRuleWithMalformedConfigIsRejected() throws Exception {
    TranslationRuleDTO dto = new TranslationRuleDTO();
    dto.setResourceServerId("rs");
    dto.setOperation("MAP_VALUES");
    dto.setExecutionOrder(10);
    // Missing target.claim
    dto.setRuleConfig(
        mapper.readTree("{\"source\":{\"claim\":\"groups\",\"values\":{\"a\":[\"b\"]}}}"));

    mvc
      .perform(post(URL).with(csrf().asHeader())
        .content(mapper.writeValueAsString(dto))
        .contentType(APPLICATION_JSON))
      .andExpect(status().isBadRequest())
      .andExpect(jsonPath("$.error").value(startsWith("Invalid ruleConfig")));
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"},
      scopes = "iam:admin.write")
  void createRuleTargetingProtectedClaimIsRejected() throws Exception {
    TranslationRuleDTO dto = new TranslationRuleDTO();
    dto.setResourceServerId("rs");
    dto.setOperation("MAP_VALUES");
    dto.setExecutionOrder(10);
    dto.setRuleConfig(mapper.readTree(
        "{\"source\":{\"claim\":\"groups\",\"values\":{\"a\":[\"b\"]}},\"target\":{\"claim\":\"jti\"}}"));

    mvc
      .perform(post(URL).with(csrf().asHeader())
        .content(mapper.writeValueAsString(dto))
        .contentType(APPLICATION_JSON))
      .andExpect(status().isBadRequest())
      .andExpect(jsonPath("$.error").value(startsWith("Claim cannot be modified")));
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"},
      scopes = "iam:admin.write")
  void createRuleWithMissingResourceServerIsRejected() throws Exception {
    TranslationRuleDTO dto = new TranslationRuleDTO();
    dto.setOperation("MAP_VALUES");
    dto.setExecutionOrder(10);
    dto.setRuleConfig(mapper.readTree(
        "{\"source\":{\"claim\":\"groups\",\"values\":{\"a\":[\"b\"]}},\"target\":{\"claim\":\"local_groups\"}}"));

    mvc
      .perform(post(URL).with(csrf().asHeader())
        .content(mapper.writeValueAsString(dto))
        .contentType(APPLICATION_JSON))
      .andExpect(status().isBadRequest());
  }

  @Test
  @WithMockOAuthUser(user = "admin", authorities = {"ROLE_USER", "ROLE_ADMIN"},
      scopes = "iam:admin.write")
  void createRuleWithMalformedJsonIsRejected() throws Exception {

    mvc.perform(post(URL).with(csrf().asHeader()).content("""
        {
          "resourceServerId": "rs",
          "operation":
        }
        """).contentType(APPLICATION_JSON))
      .andExpect(status().isBadRequest())
      .andExpect(jsonPath("$.error")
        .value("Invalid translation rule: could not parse the rule JSON representation"));
  }
}
