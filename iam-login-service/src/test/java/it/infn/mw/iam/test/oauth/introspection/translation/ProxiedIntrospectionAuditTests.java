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

import static org.hamcrest.CoreMatchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.ApplicationListener;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;

import it.infn.mw.iam.IamLoginService;
import it.infn.mw.iam.audit.events.tokens.IntrospectionTranslationEvent;
import it.infn.mw.iam.core.oauth.introspection.model.TokenTypeHint;
import it.infn.mw.iam.test.util.TokenGetterUtils;

@AutoConfigureMockMvc
@SpringBootTest(classes = {IamLoginService.class, ProxiedIntrospectionAuditTests.AuditConfig.class},
    webEnvironment = WebEnvironment.MOCK)
class ProxiedIntrospectionAuditTests extends TokenGetterUtils {

  private static final String EXTERNAL_ISSUER = "https://test-issuer.example.org";
  private static final String CLIENT_ID = "client";
  private static final String SCOPES = "openid profile email";
  private static final String EXTERNAL_JTI = "jti-external-123";

  private static final String NO_RULES_ISSUER = "https://another-issuer.example.com";

  @MockBean
  private OpaqueTokenIntrospector opaqueTokenIntrospector;

  @Autowired
  Clock clock;

  @Autowired
  AuditConfig.ListHolder auditHolder;

  @BeforeEach
  void setUp() {
    auditHolder.events.clear();
  }

  @Test
  void translationAuditRecordContainsOriginalAndFinalResponsesCorrelatedWithTheRequest()
      throws Exception {

    String token = upstreamActiveToken(EXTERNAL_ISSUER,
        List.of("old-group", "legacy-admin", "developers"), List.of("user", "admin", "operator"));

    mvc
      .perform(post(INTROSPECTION_ENDPOINT)
        .with(httpBasic(PROTECTED_RESOURCE_ID, PROTECTED_RESOURCE_SECRET))
        .contentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE)
        .param("token", token)
        .param("token_type_hint", TokenTypeHint.ACCESS_TOKEN.name()))
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.active", equalTo(true)))
      .andExpect(
          jsonPath("$.groups", equalTo(List.of("new-group", "admin", "super-admin", "developers"))))
      .andExpect(jsonPath("$.roles", equalTo(List.of("user", "admin"))));

    assertEquals(1, auditHolder.events.size());

    IntrospectionTranslationEvent event = auditHolder.events.get(0);

    assertEquals(IntrospectionTranslationEvent.OUTCOME_TRANSLATED, event.getOutcome());
    assertEquals(EXTERNAL_ISSUER, event.getIssuer());
    assertEquals(PROTECTED_RESOURCE_ID, event.getResourceServerId());
    assertNull(event.getError());
    assertEquals(EXTERNAL_JTI, event.getJti());

    assertNotNull(event.getOriginalResponse());
    assertEquals(EXTERNAL_ISSUER, event.getOriginalResponse().getAdditionalFields().get("iss"));
    assertEquals(List.of("old-group", "legacy-admin", "developers"),
        event.getOriginalResponse().getAdditionalFields().get("groups"));
    assertEquals(List.of("user", "admin", "operator"),
        event.getOriginalResponse().getAdditionalFields().get("roles"));

    assertNotNull(event.getFinalResponse());
    assertTrue(event.getFinalResponse().isActive());
    assertEquals(List.of("new-group", "admin", "super-admin", "developers"),
        event.getFinalResponse().getAdditionalFields().get("groups"));
    assertEquals(List.of("user", "admin"),
        event.getFinalResponse().getAdditionalFields().get("roles"));
  }

  @Test
  void translationAuditRecordIdentifiesAppliedRulesInExecutionOrderWithConfigVersion()
      throws Exception {

    String token = upstreamActiveToken(EXTERNAL_ISSUER,
        List.of("old-group", "legacy-admin", "developers"), List.of("user", "admin", "operator"));

    mvc
      .perform(post(INTROSPECTION_ENDPOINT)
        .with(httpBasic(PROTECTED_RESOURCE_ID, PROTECTED_RESOURCE_SECRET))
        .contentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE)
        .param("token", token)
        .param("token_type_hint", TokenTypeHint.ACCESS_TOKEN.name()))
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.active", equalTo(true)));

    IntrospectionTranslationEvent event = auditHolder.events.get(0);

    assertEquals(2, event.getRulesApplied().size());

    IntrospectionTranslationEvent.AppliedRule mapRule = event.getRulesApplied().get(0);
    assertNotNull(mapRule.ruleId());
    assertEquals("MAP_VALUES", mapRule.operation());
    assertEquals(10, mapRule.executionOrder());
    assertNotNull(mapRule.ruleConfigVersion());

    IntrospectionTranslationEvent.AppliedRule filterRule = event.getRulesApplied().get(1);
    assertNotNull(filterRule.ruleId());
    assertEquals("FILTER_VALUES", filterRule.operation());
    assertEquals(20, filterRule.executionOrder());
    assertNotNull(filterRule.ruleConfigVersion());

    String json = mapper.writeValueAsString(event);
    assertTrue(json.contains("originalResponse"));
    assertTrue(json.contains("finalResponse"));
    assertTrue(json.contains("rulesApplied"));
  }

  @Test
  void noRulesAuditRecordContainsUnchangedResponse() throws Exception {

    String token = upstreamActiveToken(NO_RULES_ISSUER,
        List.of("old-group", "legacy-admin", "developers"), List.of("user", "admin", "operator"));

    mvc
      .perform(post(INTROSPECTION_ENDPOINT)
        .with(httpBasic(PROTECTED_RESOURCE_ID, PROTECTED_RESOURCE_SECRET))
        .contentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE)
        .param("token", token)
        .param("token_type_hint", TokenTypeHint.ACCESS_TOKEN.name()))
      .andExpect(status().isOk())
      .andExpect(jsonPath("$.active", equalTo(true)))
      // Without applicable rules the response is returned unchanged
      .andExpect(jsonPath("$.groups", equalTo(List.of("old-group", "legacy-admin", "developers"))))
      .andExpect(jsonPath("$.roles", equalTo(List.of("user", "admin", "operator"))));

    assertEquals(1, auditHolder.events.size());

    IntrospectionTranslationEvent event = auditHolder.events.get(0);

    assertEquals(IntrospectionTranslationEvent.OUTCOME_NO_RULES, event.getOutcome());
    assertEquals(NO_RULES_ISSUER, event.getIssuer());
    assertEquals(PROTECTED_RESOURCE_ID, event.getResourceServerId());
    assertNull(event.getError());
    assertEquals(EXTERNAL_JTI, event.getJti());

    // No transformation performed: original and final responses are identical
    assertNotNull(event.getOriginalResponse());
    assertNotNull(event.getFinalResponse());
    assertEquals(event.getOriginalResponse().getAdditionalFields(),
        event.getFinalResponse().getAdditionalFields());
    assertTrue(event.getRulesApplied().isEmpty());
  }

  private String upstreamActiveToken(String issuer, List<String> groups, List<String> roles) {

    Map<String, Object> attrs = new HashMap<>();
    attrs.put("active", true);
    attrs.put("iss", issuer);
    attrs.put("client_id", CLIENT_ID);
    attrs.put("scope", SCOPES);
    attrs.put("groups", groups);
    attrs.put("roles", roles);

    OAuth2AuthenticatedPrincipal principal =
        new DefaultOAuth2AuthenticatedPrincipal(attrs, List.of());

    String token = buildPlainJwt(issuer, "1234", CLIENT_ID, SCOPES, clock.instant());

    when(opaqueTokenIntrospector.introspect(token)).thenReturn(principal);

    return token;
  }

  @Configuration
  public static class AuditConfig {

    @Bean
    ApplicationListener<IntrospectionTranslationEvent> translationAuditEventCaptor(
        ListHolder holder) {
      return holder.events::add;
    }

    @Bean
    ListHolder translationAuditEventHolder() {
      return new ListHolder();
    }

    static class ListHolder {
      final List<IntrospectionTranslationEvent> events = new CopyOnWriteArrayList<>();
    }
  }
}
