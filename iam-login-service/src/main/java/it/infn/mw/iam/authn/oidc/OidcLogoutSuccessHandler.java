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
package it.infn.mw.iam.authn.oidc;

import static it.infn.mw.iam.util.LogUtils.sanitizeForLogging;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.List;
import java.util.Optional;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import it.infn.mw.iam.authn.oidc.validator.OidcIdTokenHintValidator;
import it.infn.mw.iam.persistence.model.ClientDetailsEntity;
import it.infn.mw.iam.persistence.repository.client.IamClientRepository;

@Component
public class OidcLogoutSuccessHandler implements LogoutSuccessHandler {

  private static final Logger LOG = LoggerFactory.getLogger(OidcLogoutSuccessHandler.class);

  private final IamClientRepository clientRepo;
  private final OidcIdTokenHintValidator validator;

  public OidcLogoutSuccessHandler(IamClientRepository clientRepo,
      OidcIdTokenHintValidator validator) {
    this.clientRepo = clientRepo;
    this.validator = validator;
  }

  @Override
  public void onLogoutSuccess(HttpServletRequest request, HttpServletResponse response,
      Authentication authentication) throws IOException {

    String idTokenHint = request.getParameter("id_token_hint");
    String redirectUri = request.getParameter("post_logout_redirect_uri");
    String state = request.getParameter("state");

    String fallback = "/login?logout";

    if (idTokenHint == null || redirectUri == null) {
      LOG.debug("OIDC logout: missing id_token_hint or post_logout_redirect_uri");
      response.sendRedirect(fallback);
      return;
    }

    try {
      SignedJWT idToken = SignedJWT.parse(idTokenHint);

      if (!validator.isValid(idToken)) {
        LOG.debug("OIDC logout: id_token_hint validation failed");
        response.sendRedirect(fallback);
        return;
      }

      JWTClaimsSet idTokenClaims = idToken.getJWTClaimsSet();
      List<String> audience = idTokenClaims.getAudience();

      Optional<ClientDetailsEntity> client = audience.stream()
        .map(clientRepo::findByClientId)
        .filter(Optional::isPresent)
        .map(Optional::get)
        .findFirst();

      if (client.isEmpty()) {
        if (LOG.isDebugEnabled()) {
          LOG.debug("OIDC logout: no matching client found in audiences {}",
              sanitizeForLogging(String.valueOf(audience)));
        }
        response.sendRedirect(fallback);
        return;
      }

      if (!client.get().getPostLogoutRedirectUris().contains(redirectUri)) {
        if (LOG.isDebugEnabled()) {
          LOG.debug("OIDC logout redirect denied: invalid redirect URI {}",
              sanitizeForLogging(redirectUri));
        }
        response.sendRedirect(fallback);
        return;
      }

      String asciiRedirectUri = URI.create(redirectUri).toASCIIString();

      UriComponentsBuilder uriBuilder = UriComponentsBuilder.fromUri(URI.create(asciiRedirectUri));

      if (state != null) {
        uriBuilder.queryParam("state", UriUtils.encode(state, StandardCharsets.UTF_8));
      }

      response.sendRedirect(uriBuilder.build(true).toUriString());

    } catch (ParseException | IllegalArgumentException e) {
      LOG.debug("OIDC logout: invalid ID token hint or redirect URI", e);
      response.sendRedirect(fallback);
    }
  }
}
