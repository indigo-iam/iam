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
package it.infn.mw.iam.api.scim.controller;

import static it.infn.mw.iam.api.scim.controller.utils.ValidationHelper.handleValidationError;
import static it.infn.mw.iam.api.scim.model.ScimConstants.SCIM_CONTENT_TYPE;
import static org.springframework.http.HttpStatus.NO_CONTENT;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.ApplicationEventPublisherAware;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.provider.OAuth2Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.BindingResult;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import it.infn.mw.iam.api.account.AccountUtils;
import it.infn.mw.iam.api.scim.converter.OidcIdConverter;
import it.infn.mw.iam.api.scim.converter.SamlIdConverter;
import it.infn.mw.iam.api.scim.converter.SshKeyConverter;
import it.infn.mw.iam.api.scim.converter.UserConverter;
import it.infn.mw.iam.api.scim.converter.X509CertificateConverter;
import it.infn.mw.iam.api.scim.exception.ScimException;
import it.infn.mw.iam.api.scim.exception.ScimPatchOperationNotSupported;
import it.infn.mw.iam.api.scim.exception.ScimResourceNotFoundException;
import it.infn.mw.iam.api.scim.model.ScimPatchOperation;
import it.infn.mw.iam.api.scim.model.ScimUser;
import it.infn.mw.iam.api.scim.model.ScimUserPatchRequest;
import it.infn.mw.iam.api.scim.provisioning.ScimUserProvisioning;
import it.infn.mw.iam.api.scim.updater.AccountUpdater;
import it.infn.mw.iam.api.scim.updater.UpdaterType;
import it.infn.mw.iam.api.scim.updater.factory.DefaultAccountUpdaterFactory;
import it.infn.mw.iam.api.tokens.service.CachedRefreshTokenStore;
import it.infn.mw.iam.core.user.IamAccountService;
import it.infn.mw.iam.persistence.model.IamAccount;
import it.infn.mw.iam.persistence.repository.IamAccountRepository;
import it.infn.mw.iam.persistence.repository.IamGroupRepository;
import it.infn.mw.iam.persistence.repository.IamOAuthAccessTokenRepository;
import it.infn.mw.iam.persistence.repository.IamOAuthRefreshTokenRepository;
import it.infn.mw.iam.registration.validation.UsernameValidator;

@SuppressWarnings("deprecation")
@RestController
@RequestMapping("/scim/Me")
@Transactional
public class ScimMeController implements ApplicationEventPublisherAware {

  private static final Set<UpdaterType> ADMIN_PROFILE_UPDATERS =
      Set.of(UpdaterType.ACCOUNT_REPLACE_EMAIL, UpdaterType.ACCOUNT_REPLACE_PICTURE,
          UpdaterType.ACCOUNT_REMOVE_PICTURE);

  private final AccountUtils accountUtils;
  private final Clock clock;
  private final IamAccountRepository iamAccountRepository;
  private final UserConverter userConverter;
  private final DefaultAccountUpdaterFactory updatersFactory;
  private ApplicationEventPublisher eventPublisher;
  private final Set<UpdaterType> enabledUpdaters;

  public ScimMeController(Clock clock, IamAccountRepository accountRepository,
      IamGroupRepository groupRepository, IamAccountService accountService,
      IamOAuthAccessTokenRepository accessTokenRepo,
      IamOAuthRefreshTokenRepository refreshTokenRepo, UserConverter userConverter,
      PasswordEncoder passwordEncoder, OidcIdConverter oidcIdConverter,
      SamlIdConverter samlIdConverter, SshKeyConverter sshKeyConverter,
      X509CertificateConverter x509CertificateConverter, ScimUserProvisioning scimUserProvisioning,
      UsernameValidator usernameValidator, Set<UpdaterType> enabledUpdaters, AccountUtils accountUtils, CachedRefreshTokenStore refreshTokenStore) {

    this.accountUtils = accountUtils;
    this.clock = clock;
    this.iamAccountRepository = accountRepository;
    this.userConverter = userConverter;
    this.enabledUpdaters = enabledUpdaters;
    this.updatersFactory = new DefaultAccountUpdaterFactory(clock, passwordEncoder, accountRepository,
        accountService, accessTokenRepo, refreshTokenRepo, oidcIdConverter, samlIdConverter,
        sshKeyConverter, x509CertificateConverter, usernameValidator, groupRepository, refreshTokenStore);
  }

  public void setApplicationEventPublisher(ApplicationEventPublisher publisher) {
    this.eventPublisher = publisher;
  }

  @PreAuthorize("#iam.hasScope('scim:read') or hasRole('ROLE_USER')")
  @GetMapping(produces = SCIM_CONTENT_TYPE)
  public ScimUser whoami() {

    IamAccount account = getCurrentUserAccount();
    return userConverter.dtoFromEntity(account);

  }

  @PreAuthorize("#iam.hasScope('scim:write') or hasRole('ROLE_USER')")
  @PatchMapping(consumes = SCIM_CONTENT_TYPE)
  @ResponseStatus(NO_CONTENT)
  public void updateUser(
      @RequestBody @Validated(ScimUser.UpdateUserValidation.class) final ScimUserPatchRequest patchRequest,
      final BindingResult validationResult) {

    handleValidationError("Invalid Scim Patch Request", validationResult);

    IamAccount account = getCurrentUserAccount();

    patchRequest.getOperations().forEach(op -> executePatchOperation(account, op));

  }

  private void executePatchOperation(IamAccount account, ScimPatchOperation<ScimUser> op) {

    List<AccountUpdater> updaters = updatersFactory.getUpdatersForPatchOperation(account, op);
    List<AccountUpdater> updatesToPublish = new ArrayList<>();

    boolean isAdmin = accountUtils.isAdmin(account);
    boolean hasChanged = false;

    for (AccountUpdater u : updaters) {
      if (!enabledUpdaters.contains(u.getType())
          && !(isAdmin && ADMIN_PROFILE_UPDATERS.contains(u.getType()))) {
        throw new ScimPatchOperationNotSupported(u.getType().getDescription() + " not supported");
      }
      if (u.update()) {
        hasChanged = true;
        updatesToPublish.add(u);
      }
    }

    if (hasChanged) {

      account.touch(clock.instant());
      iamAccountRepository.save(account);
      for (AccountUpdater u : updatesToPublish) {
        u.publishUpdateEvent(this, eventPublisher);
      }
    }
  }

  private IamAccount getCurrentUserAccount() throws ScimException, ScimResourceNotFoundException {

    Authentication auth = SecurityContextHolder.getContext().getAuthentication();

    if (auth instanceof OAuth2Authentication) {
      OAuth2Authentication oauth = (OAuth2Authentication) auth;
      if (oauth.getUserAuthentication() == null) {
        throw new ScimException("No user linked to the current OAuth token");
      }
      auth = oauth.getUserAuthentication();
    }

    final String username = auth.getName();

    return iamAccountRepository.findByUsername(username)
      .orElseThrow(
          () -> new ScimResourceNotFoundException("No user mapped to username '" + username + "'"));
  }
}
