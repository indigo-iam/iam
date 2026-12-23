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
package it.infn.mw.iam.api.account.client;

import static it.infn.mw.iam.api.utils.ValidationErrorUtils.handleValidationError;

import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.validation.BindingResult;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.fasterxml.jackson.annotation.JsonView;

import it.infn.mw.iam.api.client.search.OwnedClientSearchForm;
import it.infn.mw.iam.api.client.search.service.ClientSearchService;
import it.infn.mw.iam.api.common.ClientViews;
import it.infn.mw.iam.api.common.ErrorDTO;
import it.infn.mw.iam.api.common.ListResponseDTO;
import it.infn.mw.iam.api.common.client.RegisteredClientDTO;
import it.infn.mw.iam.api.common.error.NoAuthenticatedUserError;

@RestController
public class AccountClientController {
  public static final String INVALID_PAGINATION_REQUEST = "Invalid pagination request";

  final ClientSearchService clientSearchService;

  public AccountClientController(ClientSearchService clientSearchService) {

    this.clientSearchService = clientSearchService;
  }

  @JsonView(ClientViews.NoSecretManagementRegistration.class)
  @PreAuthorize("hasRole('USER')")
  @GetMapping("/iam/account/me/clients")
  public ListResponseDTO<RegisteredClientDTO> getOwnedClients(@Validated OwnedClientSearchForm form,
      final BindingResult validationResult) {

    handleValidationError(INVALID_PAGINATION_REQUEST, validationResult);
    return clientSearchService.findOwnedClients(form);
  }

  @JsonView(ClientViews.NoSecretManagementRegistration.class)
  @PreAuthorize("#iam.hasScope('iam:admin.read') or #iam.hasDashboardRole('ROLE_ADMIN') or #iam.isUser(#id)")
  @GetMapping("/iam/account/{id}/clients")
  public ListResponseDTO<RegisteredClientDTO> getClientsOwnedByAccount(@PathVariable String id,
      @Validated OwnedClientSearchForm form, final BindingResult validationResult) {

    handleValidationError(INVALID_PAGINATION_REQUEST, validationResult);
    return clientSearchService.findClientsOwnedByAccount(id, form);
  }

  @ResponseStatus(value = HttpStatus.NOT_FOUND)
  @ExceptionHandler(NoAuthenticatedUserError.class)
  public ErrorDTO userNotFoundError(Exception ex) {
    return ErrorDTO.fromString(ex.getMessage());
  }
}
