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

import java.util.Date;

import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;
import javax.validation.constraints.Pattern;
import javax.validation.constraints.Size;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.annotation.JsonSerialize;

import it.infn.mw.iam.api.scim.controller.utils.JsonDateSerializer;

/**
 * Public representation of an introspection translation rule.
 *
 * <p>
 * A rule translates (transforms) the claims of a proxied token introspection response for a
 * specific issuer and requesting Resource Server. The {@code ruleConfig} carries the
 * operation-specific configuration as a JSON object. Both {@code issuer} and
 * {@code resourceServerId} are optional: when omitted (null) the rule applies to <em>any</em>
 * issuer / Resource Server, mirroring the semantics of
 * {@code TranslationRuleRepository.findApplicableRules}.
 */
public class TranslationRuleDTO {

  private Long id;

  @Size(max = 512, message = "Invalid translation rule: issuer must be at most 512 characters")
  private String issuer;

  @NotBlank(message = "Invalid translation rule: resourceServerId cannot be empty")
  @Size(max = 250,
      message = "Invalid translation rule: resourceServerId must be at most 250 characters")
  private String resourceServerId;

  @NotBlank(message = "Invalid translation rule: operation cannot be empty")
  @Pattern(regexp = "FILTER_VALUES|RENAME_CLAIM|MAP_VALUES|ADD_CLAIM|REMOVE_CLAIM",
      message = "Invalid translation rule: allowed values for 'operation' are: "
          + "'FILTER_VALUES', 'RENAME_CLAIM', 'MAP_VALUES', 'ADD_CLAIM', 'REMOVE_CLAIM'")
  private String operation;

  @NotNull(message = "Invalid translation rule: ruleConfig cannot be empty or null")
  private JsonNode ruleConfig;

  @NotNull(message = "Invalid translation rule: executionOrder cannot be empty or null")
  private Integer executionOrder;

  @JsonSerialize(using = JsonDateSerializer.class)
  private Date createdAt;

  @JsonSerialize(using = JsonDateSerializer.class)
  private Date updatedAt;

  public TranslationRuleDTO() {}

  @JsonCreator
  public TranslationRuleDTO(@JsonProperty("id") Long id, @JsonProperty("issuer") String issuer,
      @JsonProperty("resourceServerId") String resourceServerId,
      @JsonProperty("operation") String operation, @JsonProperty("ruleConfig") JsonNode ruleConfig,
      @JsonProperty("executionOrder") Integer executionOrder,
      @JsonProperty("createdAt") Date createdAt, @JsonProperty("updatedAt") Date updatedAt) {
    this.id = id;
    this.issuer = issuer;
    this.resourceServerId = resourceServerId;
    this.operation = operation;
    this.ruleConfig = ruleConfig;
    this.executionOrder = executionOrder;
    this.createdAt = createdAt;
    this.updatedAt = updatedAt;
  }

  public Long getId() {
    return id;
  }

  public void setId(Long id) {
    this.id = id;
  }

  public String getIssuer() {
    return issuer;
  }

  public void setIssuer(String issuer) {
    this.issuer = issuer;
  }

  public String getResourceServerId() {
    return resourceServerId;
  }

  public void setResourceServerId(String resourceServerId) {
    this.resourceServerId = resourceServerId;
  }

  public String getOperation() {
    return operation;
  }

  public void setOperation(String operation) {
    this.operation = operation;
  }

  public JsonNode getRuleConfig() {
    return ruleConfig;
  }

  public void setRuleConfig(JsonNode ruleConfig) {
    this.ruleConfig = ruleConfig;
  }

  public Integer getExecutionOrder() {
    return executionOrder;
  }

  public void setExecutionOrder(Integer executionOrder) {
    this.executionOrder = executionOrder;
  }

  public Date getCreatedAt() {
    return createdAt;
  }

  public void setCreatedAt(Date createdAt) {
    this.createdAt = createdAt;
  }

  public Date getUpdatedAt() {
    return updatedAt;
  }

  public void setUpdatedAt(Date updatedAt) {
    this.updatedAt = updatedAt;
  }
}
