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
package it.infn.mw.iam.api.translation_rule;

import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;

import com.fasterxml.jackson.databind.JsonNode;

import it.infn.mw.iam.audit.events.translation_rule.TranslationRuleCreatedEvent;
import it.infn.mw.iam.audit.events.translation_rule.TranslationRuleDeletedEvent;
import it.infn.mw.iam.audit.events.translation_rule.TranslationRuleUpdatedEvent;
import it.infn.mw.iam.core.oauth.introspection.translation.TranslationException;
import it.infn.mw.iam.core.oauth.introspection.translation.TranslationOperationHandler;
import it.infn.mw.iam.core.oauth.introspection.translation.utility.ProtectedClaimUtils;
import it.infn.mw.iam.persistence.model.TranslationOperation;
import it.infn.mw.iam.persistence.model.TranslationRuleEntity;
import it.infn.mw.iam.persistence.repository.TranslationRuleRepository;

@Service
public class DefaultTranslationRuleService implements TranslationRuleService {

  private final TranslationRuleRepository ruleRepository;
  private final TranslationRuleConverter converter;
  private final ApplicationEventPublisher publisher;
  private final Set<TranslationOperation> supportedOperations;

  public DefaultTranslationRuleService(TranslationRuleRepository ruleRepository,
      TranslationRuleConverter converter, ApplicationEventPublisher publisher,
      List<TranslationOperationHandler> handlers) {
    this.ruleRepository = ruleRepository;
    this.converter = converter;
    this.publisher = publisher;
    // Only the operations that actually have a registered handler can be stored: a rule
    // for an unsupported operation would fail-close every matching introspection.
    Map<TranslationOperation, TranslationOperationHandler> byOperation = handlers.stream()
      .collect(Collectors.toMap(TranslationOperationHandler::getOperation, Function.identity()));
    this.supportedOperations = EnumSet.copyOf(byOperation.keySet());
  }

  @Override
  public List<TranslationRuleEntity> findAllRules() {
    return ruleRepository.findAll();
  }

  @Override
  public Optional<TranslationRuleEntity> findRuleById(Long ruleId) {
    return ruleRepository.findById(ruleId);
  }

  @Override
  public TranslationRuleEntity createRule(TranslationRuleDTO rule) {
    validateOperationSupported(rule.getOperation());
    validateConfig(rule.getOperation(), rule.getRuleConfig());

    TranslationRuleEntity entity = converter.toModel(rule);
    TranslationRuleEntity saved = ruleRepository.save(entity);
    publisher.publishEvent(new TranslationRuleCreatedEvent(this, saved));
    return saved;
  }

  @Override
  public TranslationRuleEntity updateRule(TranslationRuleDTO rule) {
    TranslationRuleEntity existing =
        findRuleById(rule.getId()).orElseThrow(() -> notFoundError(rule.getId()));

    validateOperationSupported(rule.getOperation());
    validateConfig(rule.getOperation(), rule.getRuleConfig());

    TranslationRuleEntity target = converter.toModel(rule);
    existing.setIssuer(target.getIssuer());
    existing.setResourceServerId(target.getResourceServerId());
    existing.setOperation(target.getOperation());
    existing.setRuleConfig(target.getRuleConfig());
    existing.setExecutionOrder(target.getExecutionOrder());

    TranslationRuleEntity saved = ruleRepository.save(existing);
    publisher.publishEvent(new TranslationRuleUpdatedEvent(this, saved));
    return saved;
  }

  @Override
  public void deleteRuleById(Long ruleId) {
    TranslationRuleEntity existing = findRuleById(ruleId).orElseThrow(() -> notFoundError(ruleId));

    ruleRepository.delete(existing);
    publisher.publishEvent(new TranslationRuleDeletedEvent(this, existing));
  }

  private TranslationRuleNotFoundError notFoundError(Long id) {
    return new TranslationRuleNotFoundError(
        String.format("No translation rule found for id: %d", id));
  }

  private void validateOperationSupported(String operation) {
    TranslationOperation op = TranslationOperation.valueOf(operation);
    if (!supportedOperations.contains(op)) {
      throw new InvalidTranslationRuleError(
          "Operation not supported: no translation handler registered for " + operation);
    }
  }

  private void validateConfig(String operation, JsonNode config) {
    if (config == null || !config.isObject()) {
      throw new InvalidTranslationRuleError(
          "Invalid translation rule: ruleConfig must be a JSON object");
    }
    try {
      switch (TranslationOperation.valueOf(operation)) {
        case MAP_VALUES:
          validateMapValues(config);
          break;
        case FILTER_VALUES:
          validateFilterValues(config);
          break;
        default:
          // Future operations are validated by their own handler at execution time.
          break;
      }
    } catch (InvalidTranslationRuleError e) {
      throw e;
    } catch (Exception e) {
      throw new InvalidTranslationRuleError(
          "Invalid ruleConfig for " + operation + ": " + e.getMessage());
    }
  }

  private void validateMapValues(JsonNode config) {
    String sourceClaim = requiredClaim(config, "source", "claim");
    String targetClaim = requiredClaim(config, "target", "claim");

    // Reuse the engine's claim validation: protected claims (and, for value transformation,
    // the aud claim) are rejected at write time instead of failing at runtime.
    try {
      ProtectedClaimUtils.validateModifiable(sourceClaim);
      ProtectedClaimUtils.validateSupportedForValueTransformation(targetClaim);
    } catch (TranslationException e) {
      throw new InvalidTranslationRuleError(e.getMessage());
    }

    JsonNode values = config.path("source").path("values");
    if (!values.isObject()) {
      throw new InvalidTranslationRuleError(
          "Invalid ruleConfig for MAP_VALUES: source.values must be a JSON object");
    }
    values.fields().forEachRemaining(entry -> {
      if (!entry.getValue().isArray()) {
        throw new InvalidTranslationRuleError(
            "Invalid ruleConfig for MAP_VALUES: mapping values must be JSON arrays");
      }
    });
  }

  private void validateFilterValues(JsonNode config) {
    String claim = requiredClaim(config, "source", "claim");
    try {
      ProtectedClaimUtils.validateSupportedForValueTransformation(claim);
    } catch (TranslationException e) {
      throw new InvalidTranslationRuleError(e.getMessage());
    }

    JsonNode values = config.path("source").path("values");
    if (!values.isArray()) {
      throw new InvalidTranslationRuleError(
          "Invalid ruleConfig for FILTER_VALUES: source.values must be a JSON array");
    }
  }

  private String requiredClaim(JsonNode config, String parent, String field) {
    JsonNode value = config.path(parent).path(field);
    if (!value.isTextual() || value.asText().isBlank()) {
      throw new InvalidTranslationRuleError(
          "Invalid ruleConfig: missing or empty " + parent + "." + field);
    }
    return value.asText();
  }
}
