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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.lang.reflect.Field;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEvent;
import org.springframework.context.ApplicationEventPublisher;

import com.fasterxml.jackson.databind.ObjectMapper;

import it.infn.mw.iam.audit.events.tokens.IntrospectionTranslationEvent;
import it.infn.mw.iam.core.oauth.introspection.model.IntrospectionResponse;
import it.infn.mw.iam.core.oauth.introspection.translation.IamIntrospectionTranslationService;
import it.infn.mw.iam.core.oauth.introspection.translation.TranslationContext;
import it.infn.mw.iam.core.oauth.introspection.translation.TranslationEngine;
import it.infn.mw.iam.core.oauth.introspection.translation.TranslationException;
import it.infn.mw.iam.persistence.model.TranslationOperation;
import it.infn.mw.iam.persistence.model.TranslationRuleEntity;
import it.infn.mw.iam.persistence.repository.TranslationRuleRepository;

@ExtendWith(MockitoExtension.class)
class IamIntrospectionTranslationServiceTests {

  private static final String ISSUER = "https://issuer.example.org";
  private static final String RESOURCE_SERVER_ID = "my-resource-server";
  private static final String JTI = "token-jti-1234";
  private static final LocalDateTime RULE_UPDATED_AT = LocalDateTime.of(2026, 1, 15, 10, 30, 0);

  @Mock
  private TranslationRuleRepository ruleRepository;

  @Mock
  private TranslationEngine translationEngine;

  @Mock
  private ApplicationEventPublisher eventPublisher;

  private IamIntrospectionTranslationService translationService;

  @BeforeEach
  void setUp() {
    translationService =
        new IamIntrospectionTranslationService(ruleRepository, translationEngine,
            new ObjectMapper(), eventPublisher);
  }

  @Test
  void shouldReturnInactiveWithoutExecutingTranslationWhenResponseIsInactive() {

    IntrospectionResponse response = IntrospectionResponse.inactive();

    IntrospectionResponse result =
        translationService.translate(response, ISSUER, RESOURCE_SERVER_ID, JTI);

    assertFalse(result.isActive());
    assertTrue(result.getAdditionalFields().isEmpty());

    verifyNoInteractions(ruleRepository, translationEngine, eventPublisher);
  }

  @Test
  void shouldReturnOriginalClaimsAndRecordAuditWhenNoRulesAreFound() {

    IntrospectionResponse response =
        activeResponse(Map.of("sub", "user123", "email", "user@example.org"));

    when(ruleRepository.findApplicableRules(ISSUER, RESOURCE_SERVER_ID)).thenReturn(List.of());

    IntrospectionResponse result =
        translationService.translate(response, ISSUER, RESOURCE_SERVER_ID, JTI);

    assertTrue(result.isActive());
    assertEquals(response, result);
    assertEquals("user123", result.getAdditionalFields().get("sub"));
    assertEquals("user@example.org", result.getAdditionalFields().get("email"));

    verify(ruleRepository).findApplicableRules(ISSUER, RESOURCE_SERVER_ID);
    verifyNoInteractions(translationEngine);

    IntrospectionTranslationEvent event = captureAuditEvent();
    assertEquals(IntrospectionTranslationEvent.OUTCOME_NO_RULES, event.getOutcome());
    assertEquals(ISSUER, event.getIssuer());
    assertEquals(RESOURCE_SERVER_ID, event.getResourceServerId());
    assertEquals(JTI, event.getJti());
    assertNull(event.getError());
    assertSame(response, event.getOriginalResponse());
    assertSame(response, event.getFinalResponse());
    assertTrue(event.getRulesApplied().isEmpty());
  }

  @Test
  void shouldApplyTranslationRulesToClaimsAndRecordAudit() {

    IntrospectionResponse response = activeResponse(Map.of("sub", "user123"));

    TranslationRuleEntity rule = rule(7L, TranslationOperation.MAP_VALUES, 10);

    when(ruleRepository.findApplicableRules(ISSUER, RESOURCE_SERVER_ID)).thenReturn(List.of(rule));

    doAnswer(invocation -> {
      Map<String, Object> claims = invocation.getArgument(0);
      claims.put("local_sub", "translated-user123");
      return null;
    }).when(translationEngine).execute(anyMap(), anyList(), any(TranslationContext.class));

    IntrospectionResponse result =
        translationService.translate(response, ISSUER, RESOURCE_SERVER_ID, JTI);

    assertTrue(result.isActive());
    assertEquals("user123", result.getAdditionalFields().get("sub"));
    assertEquals("translated-user123", result.getAdditionalFields().get("local_sub"));

    verify(translationEngine).execute(anyMap(), anyList(), any(TranslationContext.class));

    // Audit record MUST contain the original upstream response and the final response
    // returned to the Resource Server, correlated with the same request, plus the rules
    // applied, their execution order and the version of the rule configuration.
    IntrospectionTranslationEvent event = captureAuditEvent();
    assertEquals(IntrospectionTranslationEvent.OUTCOME_TRANSLATED, event.getOutcome());
    assertEquals(ISSUER, event.getIssuer());
    assertEquals(RESOURCE_SERVER_ID, event.getResourceServerId());
    assertEquals(JTI, event.getJti());
    assertNull(event.getError());
    assertSame(response, event.getOriginalResponse());
    assertSame(result, event.getFinalResponse());
    assertEquals("user123", event.getOriginalResponse().getAdditionalFields().get("sub"));
    assertEquals("translated-user123",
        event.getFinalResponse().getAdditionalFields().get("local_sub"));

    assertEquals(1, event.getRulesApplied().size());
    IntrospectionTranslationEvent.AppliedRule appliedRule = event.getRulesApplied().get(0);
    assertEquals(7L, appliedRule.ruleId());
    assertEquals("MAP_VALUES", appliedRule.operation());
    assertEquals(10, appliedRule.executionOrder());
    assertEquals(RULE_UPDATED_AT.toString(), appliedRule.ruleConfigVersion());
  }

  @Test
  void shouldReturnInactiveAndRecordErrorOutcomeWhenTranslationFails() {

    IntrospectionResponse response = activeResponse(Map.of("sub", "user123"));

    TranslationRuleEntity rule1 = rule(7L, TranslationOperation.MAP_VALUES, 10);
    TranslationRuleEntity rule2 = rule(8L, TranslationOperation.FILTER_VALUES, 20);

    when(ruleRepository.findApplicableRules(ISSUER, RESOURCE_SERVER_ID))
      .thenReturn(List.of(rule1, rule2));

    doThrow(new TranslationException("Invalid translation rule")).when(translationEngine)
      .execute(anyMap(), anyList(), any(TranslationContext.class));

    IntrospectionResponse result =
        translationService.translate(response, ISSUER, RESOURCE_SERVER_ID, JTI);

    assertFalse(result.isActive());
    assertTrue(result.getAdditionalFields().isEmpty());

    // If translation fails, the audit record MUST instead record the upstream response and
    // the error outcome.
    IntrospectionTranslationEvent event = captureAuditEvent();
    assertEquals(IntrospectionTranslationEvent.OUTCOME_FAILED, event.getOutcome());
    assertEquals(ISSUER, event.getIssuer());
    assertEquals(RESOURCE_SERVER_ID, event.getResourceServerId());
    assertEquals(JTI, event.getJti());
    assertEquals("Invalid translation rule", event.getError());
    assertSame(response, event.getOriginalResponse());
    assertNull(event.getFinalResponse());

    // The rules attempted to be applied, in execution order, must be identified.
    assertEquals(2, event.getRulesApplied().size());
    assertEquals(7L, event.getRulesApplied().get(0).ruleId());
    assertEquals(10, event.getRulesApplied().get(0).executionOrder());
    assertEquals(8L, event.getRulesApplied().get(1).ruleId());
    assertEquals(20, event.getRulesApplied().get(1).executionOrder());
  }

  @Test
  void shouldReturnInactiveAndRecordErrorOutcomeWhenRepositoryFails() {

    IntrospectionResponse response = activeResponse(Map.of("sub", "user123"));

    when(ruleRepository.findApplicableRules(ISSUER, RESOURCE_SERVER_ID))
      .thenThrow(new IllegalStateException("Database unavailable"));

    IntrospectionResponse result =
        translationService.translate(response, ISSUER, RESOURCE_SERVER_ID, JTI);

    assertFalse(result.isActive());
    assertTrue(result.getAdditionalFields().isEmpty());

    verifyNoInteractions(translationEngine);

    // The upstream response is available, so it MUST be recorded with the error outcome.
    IntrospectionTranslationEvent event = captureAuditEvent();
    assertEquals(IntrospectionTranslationEvent.OUTCOME_FAILED, event.getOutcome());
    assertEquals("Database unavailable", event.getError());
    assertSame(response, event.getOriginalResponse());
    assertNull(event.getFinalResponse());
    assertTrue(event.getRulesApplied().isEmpty());
  }

  @Test
  void shouldStillReturnInactiveWhenAuditPublishingFails() {

    IntrospectionResponse response = activeResponse(Map.of("sub", "user123"));

    TranslationRuleEntity rule = rule(7L, TranslationOperation.MAP_VALUES, 10);

    when(ruleRepository.findApplicableRules(ISSUER, RESOURCE_SERVER_ID)).thenReturn(List.of(rule));

    doAnswer(invocation -> {
      Map<String, Object> claims = invocation.getArgument(0);
      claims.put("local_sub", "translated-user123");
      return null;
    }).when(translationEngine).execute(anyMap(), anyList(), any(TranslationContext.class));

    doThrow(new RuntimeException("audit sink unavailable")).when(eventPublisher)
      .publishEvent(any(ApplicationEvent.class));

    IntrospectionResponse result =
        translationService.translate(response, ISSUER, RESOURCE_SERVER_ID, JTI);

    // A failure in audit publishing must not break the translation flow.
    assertTrue(result.isActive());
    assertEquals("translated-user123", result.getAdditionalFields().get("local_sub"));

    verify(eventPublisher).publishEvent(any(ApplicationEvent.class));
  }

  @Test
  @SuppressWarnings("unchecked")
  void shouldNotModifyOriginalClaimsWhenTranslationChangesNestedValues() {

    List<String> originalEntitlements = new ArrayList<>(List.of("external:read", "external:write"));

    IntrospectionResponse response = activeResponse(Map.of("entitlements", originalEntitlements));

    TranslationRuleEntity rule = new TranslationRuleEntity();

    when(ruleRepository.findApplicableRules(ISSUER, RESOURCE_SERVER_ID)).thenReturn(List.of(rule));

    doAnswer(invocation -> {
      Map<String, Object> claims = invocation.getArgument(0);

      List<String> entitlements = (List<String>) claims.get("entitlements");

      entitlements.set(0, "local:read");

      return null;
    }).when(translationEngine).execute(anyMap(), anyList(), any(TranslationContext.class));

    IntrospectionResponse result =
        translationService.translate(response, ISSUER, RESOURCE_SERVER_ID, JTI);

    // The translated response contains the change
    List<String> translatedEntitlements =
        (List<String>) result.getAdditionalFields().get("entitlements");

    assertEquals("local:read", translatedEntitlements.get(0));

    // The original response must not be modified
    List<String> originalResponseEntitlements =
        (List<String>) response.getAdditionalFields().get("entitlements");

    assertEquals("external:read", originalResponseEntitlements.get(0));
    assertEquals("external:write", originalResponseEntitlements.get(1));

    // The audit record preserves the original values in the upstream response
    IntrospectionTranslationEvent event = captureAuditEvent();
    List<String> auditedOriginal =
        (List<String>) event.getOriginalResponse().getAdditionalFields().get("entitlements");
    assertEquals(List.of("external:read", "external:write"), auditedOriginal);
  }

  private IntrospectionTranslationEvent captureAuditEvent() {
    ArgumentCaptor<IntrospectionTranslationEvent> captor =
        ArgumentCaptor.forClass(IntrospectionTranslationEvent.class);
    verify(eventPublisher).publishEvent(captor.capture());
    return captor.getValue();
  }

  private TranslationRuleEntity rule(Long id, TranslationOperation operation, int executionOrder) {
    TranslationRuleEntity rule = new TranslationRuleEntity();
    rule.setId(id);
    rule.setOperation(operation);
    rule.setExecutionOrder(executionOrder);
    rule.setRuleConfig("{}");
    // updatedAt is managed by JPA lifecycle callbacks, so set it via reflection for the test
    setUpdatedAt(rule, RULE_UPDATED_AT);
    return rule;
  }

  private void setUpdatedAt(TranslationRuleEntity rule, LocalDateTime updatedAt) {
    try {
      Field field = TranslationRuleEntity.class.getDeclaredField("updatedAt");
      field.setAccessible(true);
      field.set(rule, updatedAt);
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException("Unable to set updatedAt on TranslationRuleEntity", e);
    }
  }

  private IntrospectionResponse activeResponse(Map<String, Object> claims) {
    IntrospectionResponse.Builder builder = new IntrospectionResponse.Builder(true);

    claims.forEach(builder::addField);

    return builder.build();
  }
}
