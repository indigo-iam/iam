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

import java.util.ArrayList;
import java.util.List;

import javax.validation.Valid;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import it.infn.mw.iam.api.common.ErrorDTO;

/**
 * Management API for the introspection translation rules (AARC-G052).
 */
@RestController
public class TranslationRuleController {

  private static final Logger LOG = LoggerFactory.getLogger(TranslationRuleController.class);

  private final TranslationRuleService ruleService;
  private final TranslationRuleConverter converter;

  public TranslationRuleController(TranslationRuleService ruleService,
      TranslationRuleConverter converter) {
    this.ruleService = ruleService;
    this.converter = converter;
  }

  @GetMapping(value = "/iam/translation_rules")
  @PreAuthorize("#iam.hasScope('iam:admin.read') or #iam.hasDashboardRole('ROLE_ADMIN')")
  public List<TranslationRuleDTO> listRules() {

    List<TranslationRuleDTO> dtos = new ArrayList<>();

    ruleService.findAllRules().forEach(r -> dtos.add(converter.fromModel(r)));

    return dtos;
  }

  @PostMapping(value = "/iam/translation_rules")
  @ResponseStatus(code = HttpStatus.CREATED)
  @PreAuthorize("#iam.hasScope('iam:admin.write') or #iam.hasDashboardRole('ROLE_ADMIN')")
  public void addRule(@Valid @RequestBody TranslationRuleDTO rule, BindingResult validationResult) {

    if (validationResult.hasErrors()) {
      throw buildValidationError(validationResult);
    }

    ruleService.createRule(rule);
  }

  @GetMapping(value = "/iam/translation_rules/{id}")
  @PreAuthorize("#iam.hasScope('iam:admin.read') or #iam.hasDashboardRole('ROLE_ADMIN')")
  public TranslationRuleDTO getRule(@PathVariable Long id) {

    return converter.fromModel(ruleService.findRuleById(id)
      .orElseThrow(
          () -> new TranslationRuleNotFoundError("No translation rule found for id: " + id)));
  }

  @PutMapping(value = "/iam/translation_rules/{id}")
  @ResponseStatus(code = HttpStatus.NO_CONTENT)
  @PreAuthorize("#iam.hasScope('iam:admin.write') or #iam.hasDashboardRole('ROLE_ADMIN')")
  public void updateRule(@PathVariable Long id, @Valid @RequestBody TranslationRuleDTO rule,
      BindingResult validationResult) {

    if (validationResult.hasErrors()) {
      throw buildValidationError(validationResult);
    }

    rule.setId(id);

    ruleService.updateRule(rule);
  }

  @DeleteMapping(value = "/iam/translation_rules/{id}")
  @ResponseStatus(code = HttpStatus.NO_CONTENT)
  @PreAuthorize("#iam.hasScope('iam:admin.write') or #iam.hasDashboardRole('ROLE_ADMIN')")
  public void deleteRule(@PathVariable Long id) {

    ruleService.deleteRuleById(id);
  }

  @ResponseStatus(value = HttpStatus.NOT_FOUND)
  @ExceptionHandler(TranslationRuleNotFoundError.class)
  public ErrorDTO notFoundError(Exception ex) {
    return ErrorDTO.fromString(ex.getMessage());
  }

  @ResponseStatus(value = HttpStatus.BAD_REQUEST)
  @ExceptionHandler(InvalidTranslationRuleError.class)
  public ErrorDTO validationError(Exception ex) {
    return ErrorDTO.fromString(ex.getMessage());
  }

  @ResponseStatus(value = HttpStatus.BAD_REQUEST)
  @ExceptionHandler(HttpMessageNotReadableException.class)
  public ErrorDTO invalidRequestBody(Exception ex) {
    if (LOG.isDebugEnabled()) {
      LOG.debug("Error parsing translation rule JSON: {}", ex.getMessage(), ex);
    }
    return ErrorDTO
      .fromString("Invalid translation rule: could not parse the rule JSON representation");
  }

  protected InvalidTranslationRuleError buildValidationError(BindingResult result) {
    String firstErrorMessage = result.getAllErrors().get(0).getDefaultMessage();
    return new InvalidTranslationRuleError(firstErrorMessage);
  }
}
