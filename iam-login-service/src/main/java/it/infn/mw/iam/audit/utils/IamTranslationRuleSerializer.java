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
package it.infn.mw.iam.audit.utils;

import static java.util.Objects.isNull;

import java.io.IOException;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.JsonSerializer;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializerProvider;

import it.infn.mw.iam.persistence.model.TranslationRuleEntity;

public class IamTranslationRuleSerializer extends JsonSerializer<TranslationRuleEntity> {

  @Override
  public void serialize(TranslationRuleEntity value, JsonGenerator gen,
      SerializerProvider serializers) throws IOException {

    gen.writeStartObject();

    if (isNull(value.getId())) {
      gen.writeNullField("id");
    } else {
      gen.writeNumberField("id", value.getId());
    }

    gen.writeStringField("issuer", value.getIssuer());
    gen.writeStringField("resource_server_id", value.getResourceServerId());
    gen.writeStringField("operation", value.getOperation().name());
    gen.writeFieldName("rule_config");

    try {
      ObjectMapper objectMapper = new ObjectMapper();
      JsonNode ruleConfig = objectMapper.readTree(value.getRuleConfig());
      gen.writeTree(ruleConfig);
    } catch (JsonProcessingException e) {
      throw JsonMappingException.from(gen, "Unable to serialize translation rule configuration", e);
    }

    gen.writeNumberField("execution_order", value.getExecutionOrder());

    if (!isNull(value.getCreatedAt())) {
      gen.writeStringField("created_at", value.getCreatedAt().toString());
    }

    if (!isNull(value.getUpdatedAt())) {
      gen.writeStringField("updated_at", value.getUpdatedAt().toString());
    }

    gen.writeEndObject();
  }
}
