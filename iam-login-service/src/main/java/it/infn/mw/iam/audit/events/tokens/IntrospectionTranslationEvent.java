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
package it.infn.mw.iam.audit.events.tokens;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;

import it.infn.mw.iam.audit.events.IamAuditApplicationEvent;
import it.infn.mw.iam.audit.events.IamEventCategory;
import it.infn.mw.iam.core.oauth.introspection.model.IntrospectionResponse;
import it.infn.mw.iam.persistence.model.TranslationRuleEntity;

@JsonPropertyOrder({"timestamp", "@type", "category", "principal", "message", "issuer",
    "resourceServerId", "jti", "outcome", "error", "originalResponse", "finalResponse",
    "rulesApplied"})
public class IntrospectionTranslationEvent extends IamAuditApplicationEvent {

  private static final long serialVersionUID = 5920841736192047381L;

  public static final String OUTCOME_TRANSLATED = "TRANSLATED";
  public static final String OUTCOME_NO_RULES = "NO_RULES_APPLIED";
  public static final String OUTCOME_FAILED = "FAILED";

  private final String issuer;
  private final String resourceServerId;
  private final String jti;
  private final String outcome;
  @JsonInclude(JsonInclude.Include.NON_NULL)
  private final String error;
  @JsonInclude(JsonInclude.Include.NON_NULL)
  private final IntrospectionResponse originalResponse;
  @JsonInclude(JsonInclude.Include.NON_NULL)
  private final IntrospectionResponse finalResponse;
  private final List<AppliedRule> rulesApplied;

  public IntrospectionTranslationEvent(Object source, String issuer, String resourceServerId,
      String jti, String outcome, String error, IntrospectionResponse originalResponse,
      IntrospectionResponse finalResponse, List<AppliedRule> rulesApplied) {

    super(IamEventCategory.TOKEN, source, "Proxied token introspection translation: " + outcome);

    this.issuer = issuer;
    this.resourceServerId = resourceServerId;
    this.jti = jti;
    this.outcome = outcome;
    this.error = error;
    this.originalResponse = originalResponse;
    this.finalResponse = finalResponse;
    this.rulesApplied = (rulesApplied == null) ? List.of() : List.copyOf(rulesApplied);
  }

  public String getIssuer() {
    return issuer;
  }

  public String getResourceServerId() {
    return resourceServerId;
  }

  public String getJti() {
    return jti;
  }

  public String getOutcome() {
    return outcome;
  }

  public String getError() {
    return error;
  }

  public IntrospectionResponse getOriginalResponse() {
    return originalResponse;
  }

  public IntrospectionResponse getFinalResponse() {
    return finalResponse;
  }

  public List<AppliedRule> getRulesApplied() {
    return rulesApplied;
  }

  /**
   * Identifies a translation rule applied (or attempted) during a translation operation: its id,
   * operation, execution order (rules are executed from lowest to highest {@code executionOrder};
   * ties are broken by rule id) and the version of the rule configuration, i.e. the
   * {@code updatedAt} timestamp of the rule configuration.
   */
  @JsonPropertyOrder({"ruleId", "operation", "executionOrder", "ruleConfigVersion"})
  public record AppliedRule(Long ruleId, String operation, Integer executionOrder,
      String ruleConfigVersion) {
  }

  /**
   * Builds the {@link AppliedRule} entries of an audit record from the rules retrieved for a
   * translation operation, preserving execution order.
   */
  public static List<AppliedRule> toAppliedRules(Collection<TranslationRuleEntity> rules) {

    List<AppliedRule> result = new ArrayList<>();

    if (rules != null) {
      rules.forEach(r -> result
        .add(new AppliedRule(r.getId(), r.getOperation() == null ? null : r.getOperation().name(),
            r.getExecutionOrder(), r.getUpdatedAt() == null ? null : r.getUpdatedAt().toString())));
    }

    return result;
  }
}
