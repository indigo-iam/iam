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

import java.time.ZoneId;
import java.util.Date;

import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import it.infn.mw.iam.persistence.model.TranslationOperation;
import it.infn.mw.iam.persistence.model.TranslationRuleEntity;

@Component
public class TranslationRuleConverter {

  private final ObjectMapper objectMapper;

  public TranslationRuleConverter(ObjectMapper objectMapper) {
    this.objectMapper = objectMapper;
  }

  public TranslationRuleDTO fromModel(TranslationRuleEntity model) {
    TranslationRuleDTO dto = new TranslationRuleDTO();

    dto.setId(model.getId());
    dto.setIssuer(model.getIssuer());
    dto.setResourceServerId(model.getResourceServerId());
    dto.setOperation(model.getOperation().name());
    dto.setRuleConfig(parseConfig(model.getRuleConfig()));
    dto.setExecutionOrder(model.getExecutionOrder());
    dto.setCreatedAt(toDate(model.getCreatedAt()));
    dto.setUpdatedAt(toDate(model.getUpdatedAt()));

    return dto;
  }

  private Date toDate(java.time.LocalDateTime localDateTime) {
    if (localDateTime == null) {
      return null;
    }
    return Date.from(localDateTime.atZone(ZoneId.systemDefault()).toInstant());
  }

  public TranslationRuleEntity toModel(TranslationRuleDTO dto) {
    TranslationRuleEntity rule = new TranslationRuleEntity();

    rule.setIssuer(dto.getIssuer());
    rule.setResourceServerId(dto.getResourceServerId());
    rule.setOperation(TranslationOperation.valueOf(dto.getOperation()));
    rule.setRuleConfig(writeConfig(dto.getRuleConfig()));
    rule.setExecutionOrder(dto.getExecutionOrder());

    return rule;
  }

  private JsonNode parseConfig(String config) {
    if (config == null) {
      return null;
    }
    try {
      return objectMapper.readTree(config);
    } catch (Exception e) {
      // ruleConfig is validated as JSON at write time; fall back to a text node so that
      // reading a legacy or malformed rule never fails.
      return objectMapper.getNodeFactory().textNode(config);
    }
  }

  private String writeConfig(JsonNode config) {
    return config.toString();
  }
}
