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
package it.infn.mw.iam.audit.events.translation_rule;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;

import it.infn.mw.iam.audit.events.IamAuditApplicationEvent;
import it.infn.mw.iam.audit.events.IamEventCategory;
import it.infn.mw.iam.audit.utils.IamTranslationRuleSerializer;
import it.infn.mw.iam.persistence.model.TranslationRuleEntity;

public abstract class TranslationRuleEvent extends IamAuditApplicationEvent {

  private static final long serialVersionUID = 1L;

  @JsonSerialize(using = IamTranslationRuleSerializer.class)
  private final TranslationRuleEntity rule;

  protected TranslationRuleEvent(Object source, String message, TranslationRuleEntity rule) {
    super(IamEventCategory.TRANSLATION_RULE, source, message);
    this.rule = rule;
  }

  public TranslationRuleEntity getRule() {
    return rule;
  }
}
