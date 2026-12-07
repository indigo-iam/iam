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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.instanceOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.AdditionalAnswers.returnsFirstArg;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEvent;
import org.springframework.context.ApplicationEventPublisher;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import it.infn.mw.iam.api.translation_rule.DefaultTranslationRuleService;
import it.infn.mw.iam.api.translation_rule.InvalidTranslationRuleError;
import it.infn.mw.iam.api.translation_rule.TranslationRuleConverter;
import it.infn.mw.iam.api.translation_rule.TranslationRuleDTO;
import it.infn.mw.iam.api.translation_rule.TranslationRuleNotFoundError;
import it.infn.mw.iam.audit.events.translation_rule.TranslationRuleCreatedEvent;
import it.infn.mw.iam.audit.events.translation_rule.TranslationRuleDeletedEvent;
import it.infn.mw.iam.audit.events.translation_rule.TranslationRuleUpdatedEvent;
import it.infn.mw.iam.core.oauth.introspection.translation.FilterValuesHandler;
import it.infn.mw.iam.core.oauth.introspection.translation.MapValuesHandler;
import it.infn.mw.iam.persistence.model.TranslationOperation;
import it.infn.mw.iam.persistence.model.TranslationRuleEntity;
import it.infn.mw.iam.persistence.repository.TranslationRuleRepository;

@ExtendWith(MockitoExtension.class)
class TranslationRuleServiceTests {

  @Mock
  TranslationRuleRepository ruleRepository;

  @Mock
  ApplicationEventPublisher eventPublisher;

  @Captor
  ArgumentCaptor<ApplicationEvent> eventCaptor;

  private DefaultTranslationRuleService service;

  @BeforeEach
  void init() {
    ObjectMapper mapper = new ObjectMapper();
    TranslationRuleConverter converter = new TranslationRuleConverter(mapper);

    service = new DefaultTranslationRuleService(ruleRepository, converter, eventPublisher,
        List.of(new MapValuesHandler(mapper), new FilterValuesHandler(mapper)));
  }

  private TranslationRuleDTO validDto() throws Exception {
    TranslationRuleDTO dto = new TranslationRuleDTO();
    dto.setResourceServerId("protected-resource");
    dto.setOperation("MAP_VALUES");
    dto.setExecutionOrder(10);
    dto.setRuleConfig(new ObjectMapper()
      .readTree("{\"source\":{\"claim\":\"groups\",\"values\":{\"old-group\":[\"new-group\"]}}}"));
    return dto;
  }

  @Test
  void testCreateRaisesCreatedEvent() throws Exception {
    when(ruleRepository.save(Mockito.any(TranslationRuleEntity.class)))
      .thenAnswer(returnsFirstArg());

    TranslationRuleEntity saved = service.createRule(validDto());

    assertEquals("MAP_VALUES", saved.getOperation().name());
    assertEquals("protected-resource", saved.getResourceServerId());

    verify(eventPublisher).publishEvent(eventCaptor.capture());
    ApplicationEvent event = eventCaptor.getValue();
    assertThat(event, instanceOf(TranslationRuleCreatedEvent.class));
    assertThat(((TranslationRuleCreatedEvent) event).getRule(), equalTo(saved));

    ObjectMapper mapper = new ObjectMapper();
    JsonNode json = mapper.readTree(mapper.writeValueAsString(event));

    assertTrue(json.get("rule").get("rule_config").isObject());
    assertEquals("groups", json.get("rule").get("rule_config").get("source").get("claim").asText());
  }

  @Test
  void testUpdateRaisesUpdatedEvent() throws Exception {
    TranslationRuleEntity existing = new TranslationRuleEntity();
    existing.setId(1L);
    existing.setResourceServerId("rs");
    existing.setOperation(TranslationOperation.MAP_VALUES);
    existing.setRuleConfig("{}");
    existing.setExecutionOrder(10);

    when(ruleRepository.findById(1L)).thenReturn(Optional.of(existing));
    when(ruleRepository.save(Mockito.any(TranslationRuleEntity.class)))
      .thenAnswer(returnsFirstArg());

    TranslationRuleDTO dto = validDto();
    dto.setId(1L);
    dto.setExecutionOrder(20);

    TranslationRuleEntity saved = service.updateRule(dto);

    assertEquals(1L, saved.getId());
    assertEquals(20, saved.getExecutionOrder());

    verify(eventPublisher).publishEvent(eventCaptor.capture());
    assertThat(eventCaptor.getValue(), instanceOf(TranslationRuleUpdatedEvent.class));
  }

  @Test
  void testDeleteRaisesDeletedEvent() {
    TranslationRuleEntity existing = new TranslationRuleEntity();
    existing.setId(1L);

    when(ruleRepository.findById(1L)).thenReturn(Optional.of(existing));

    service.deleteRuleById(1L);

    verify(ruleRepository).delete(existing);
    verify(eventPublisher).publishEvent(eventCaptor.capture());
    assertThat(eventCaptor.getValue(), instanceOf(TranslationRuleDeletedEvent.class));
  }

  @Test
  void testUpdateNonExistingRuleThrowsNotFound() throws Exception {
    when(ruleRepository.findById(99L)).thenReturn(Optional.empty());

    TranslationRuleDTO dto = validDto();
    dto.setId(99L);

    assertThrows(TranslationRuleNotFoundError.class, () -> service.updateRule(dto));
  }

  @Test
  void testCreateUnsupportedOperationRejected() throws Exception {
    TranslationRuleDTO dto = validDto();
    dto.setOperation("RENAME_CLAIM");

    InvalidTranslationRuleError e =
        assertThrows(InvalidTranslationRuleError.class, () -> service.createRule(dto));
    assertTrue(e.getMessage().startsWith("Operation not supported"));
  }

  @Test
  void testCreateMapValuesNonStringReplacementRejected() throws Exception {
    TranslationRuleDTO dto = validDto();
    dto.setRuleConfig(new ObjectMapper().readTree(
        "{\"source\":{\"claim\":\"groups\",\"values\":{\"old-group\":[\"new-group\",42]}}}"));

    InvalidTranslationRuleError e =
        assertThrows(InvalidTranslationRuleError.class, () -> service.createRule(dto));
    assertTrue(e.getMessage().startsWith("Invalid ruleConfig for MAP_VALUES"));
    assertTrue(e.getMessage().contains("replacement values must be Strings"));
    assertTrue(e.getMessage().contains("old-group"));
  }

  @Test
  void testCreateMapValuesNonArrayMappingRejected() throws Exception {
    TranslationRuleDTO dto = validDto();
    dto.setRuleConfig(new ObjectMapper()
      .readTree("{\"source\":{\"claim\":\"groups\",\"values\":{\"old-group\":\"new-group\"}}}"));

    InvalidTranslationRuleError e =
        assertThrows(InvalidTranslationRuleError.class, () -> service.createRule(dto));
    assertTrue(e.getMessage().startsWith("Invalid ruleConfig for MAP_VALUES"));
    assertTrue(e.getMessage().contains("mapping values must be a JSON array"));
  }

  @Test
  void testCreateFilterValuesNonStringElementRejected() throws Exception {
    TranslationRuleDTO dto = new TranslationRuleDTO();
    dto.setResourceServerId("protected-resource");
    dto.setOperation("FILTER_VALUES");
    dto.setExecutionOrder(20);
    dto.setRuleConfig(
        new ObjectMapper().readTree("{\"source\":{\"claim\":\"roles\",\"values\":[\"user\",42]}}"));

    InvalidTranslationRuleError e =
        assertThrows(InvalidTranslationRuleError.class, () -> service.createRule(dto));
    assertTrue(e.getMessage().startsWith("Invalid ruleConfig for FILTER_VALUES"));
    assertTrue(e.getMessage().contains("only Strings"));
  }

  @Test
  void testCreateFilterValuesValidConfigAccepted() throws Exception {
    when(ruleRepository.save(Mockito.any(TranslationRuleEntity.class)))
      .thenAnswer(returnsFirstArg());

    TranslationRuleDTO dto = new TranslationRuleDTO();
    dto.setResourceServerId("protected-resource");
    dto.setOperation("FILTER_VALUES");
    dto.setExecutionOrder(20);
    dto.setRuleConfig(new ObjectMapper()
      .readTree("{\"source\":{\"claim\":\"roles\",\"values\":[\"user\",\"admin\"]}}"));

    TranslationRuleEntity saved = service.createRule(dto);

    assertEquals("FILTER_VALUES", saved.getOperation().name());
  }
}
