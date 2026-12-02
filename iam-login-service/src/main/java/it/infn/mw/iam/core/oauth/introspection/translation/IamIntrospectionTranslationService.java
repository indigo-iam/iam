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
package it.infn.mw.iam.core.oauth.introspection.translation;

import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import it.infn.mw.iam.audit.events.tokens.IntrospectionTranslationEvent;
import it.infn.mw.iam.audit.events.tokens.IntrospectionTranslationEvent.AppliedRule;
import it.infn.mw.iam.core.oauth.introspection.model.IntrospectionResponse;
import it.infn.mw.iam.persistence.model.TranslationRuleEntity;
import it.infn.mw.iam.persistence.repository.TranslationRuleRepository;

@Service
public class IamIntrospectionTranslationService {

  private static final Logger LOG =
      LoggerFactory.getLogger(IamIntrospectionTranslationService.class);

  private final TranslationRuleRepository ruleRepository;
  private final TranslationEngine translationEngine;
  private final ObjectMapper objectMapper;
  private final ApplicationEventPublisher eventPublisher;

  public IamIntrospectionTranslationService(TranslationRuleRepository ruleRepository,
      TranslationEngine translationEngine, ObjectMapper objectMapper,
      ApplicationEventPublisher eventPublisher) {
    this.ruleRepository = ruleRepository;
    this.translationEngine = translationEngine;
    this.objectMapper = objectMapper;
    this.eventPublisher = eventPublisher;
  }

  public IntrospectionResponse translate(IntrospectionResponse response, String issuer,
      String resourceServerId, String jti) {

    if (!response.isActive()) {
      return IntrospectionResponse.inactive();
    }

    List<TranslationRuleEntity> rules;

    try {
      rules = ruleRepository.findApplicableRules(issuer, resourceServerId);
    } catch (Exception e) {
      return failClosed(issuer, resourceServerId, jti, response, null, e);
    }

    if (rules.isEmpty()) {
      publishAudit(issuer, resourceServerId, jti, IntrospectionTranslationEvent.OUTCOME_NO_RULES,
          null, new IntrospectionTranslationEvent.TranslationResult(response, response,
              IntrospectionTranslationEvent.toAppliedRules(rules)));
      return response;
    }

    try {
      Map<String, Object> claims = objectMapper.convertValue(response.getAdditionalFields(),
          new TypeReference<Map<String, Object>>() {});

      TranslationContext context = new TranslationContext(issuer, resourceServerId);

      translationEngine.execute(claims, rules, context);

      IntrospectionResponse translated = IntrospectionResponse.from(true, claims);

      publishAudit(issuer, resourceServerId, jti, IntrospectionTranslationEvent.OUTCOME_TRANSLATED,
          null, new IntrospectionTranslationEvent.TranslationResult(response, translated,
              IntrospectionTranslationEvent.toAppliedRules(rules)));

      return translated;

    } catch (Exception e) {
      return failClosed(issuer, resourceServerId, jti, response,
          IntrospectionTranslationEvent.toAppliedRules(rules), e);
    }
  }

  private IntrospectionResponse failClosed(String issuer, String resourceServerId, String jti,
      IntrospectionResponse originalResponse, List<AppliedRule> rulesApplied, Exception error) {

    LOG.error("Token introspection translation failed for issuer {} and RS {}", issuer,
        resourceServerId, error);

    publishAudit(issuer, resourceServerId, jti, IntrospectionTranslationEvent.OUTCOME_FAILED,
        error.getMessage(),
        new IntrospectionTranslationEvent.TranslationResult(originalResponse, null, rulesApplied));

    return IntrospectionResponse.inactive();
  }

  private void publishAudit(String issuer, String resourceServerId, String jti, String outcome,
      String error, IntrospectionTranslationEvent.TranslationResult result) {

    IntrospectionTranslationEvent event = new IntrospectionTranslationEvent(this, issuer,
        resourceServerId, jti, outcome, error, result);

    try {
      eventPublisher.publishEvent(event);
    } catch (Exception e) {
      LOG.error("Failed to publish translation audit event for issuer {} and RS {}", issuer,
          resourceServerId, e);
    }
  }
}
