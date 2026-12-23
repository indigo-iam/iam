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
package it.infn.mw.iam.core.web;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Set;

import org.springframework.security.oauth2.common.exceptions.InvalidRequestException;
import org.springframework.security.oauth2.common.exceptions.OAuth2Exception;
import org.springframework.security.oauth2.provider.ClientDetails;
import org.springframework.security.oauth2.provider.endpoint.DefaultRedirectResolver;

import com.google.common.base.Strings;

import it.infn.mw.iam.core.oauth.consent.BlockedUriService;
import it.infn.mw.iam.persistence.model.ApplicationType;
import it.infn.mw.iam.persistence.model.ClientDetailsEntity;

@SuppressWarnings("deprecation")
public class BlockedUriAwareRedirectResolver extends DefaultRedirectResolver {

  private static final Set<String> LOOPBACK_HOSTS =
      Set.of("localhost", "127.0.0.1", "[::1]", "[0:0:0:0:0:0:0:1]");

  private final BlockedUriService blockedUriService;
  private final boolean strictMatch;

  public BlockedUriAwareRedirectResolver(BlockedUriService blockedUriService,
      boolean strictMatch) {
    this.blockedUriService = blockedUriService;
    this.strictMatch = strictMatch;
  }

  @Override
  public String resolveRedirect(String requestedRedirect, ClientDetails client)
      throws OAuth2Exception {
    String registration = isStrictMatch() ? loopbackRegistration(requestedRedirect, client) : null;
    String redirect;
    if (registration == null) {
      redirect = super.resolveRedirect(requestedRedirect, client);
    } else {
      // Keep Spring's grant checks, then check and return the actual callback.
      super.resolveRedirect(registration, client);
      redirect = requestedRedirect;
    }
    if (blockedUriService.isBlockedUri(redirect)) {
      throw new InvalidRequestException("The supplied redirect_uri is not allowed on this server.");
    }
    return redirect;
  }

  // RFC 8252 sections 7.3 and 8.4. Only the port may vary for native apps.
  private static String loopbackRegistration(String requested, ClientDetails client) {
    if (requested == null || !(client instanceof ClientDetailsEntity entity)
        || entity.getApplicationType() != ApplicationType.NATIVE) {
      return null;
    }

    String key = withoutLoopbackPort(requested);
    Set<String> registered = client.getRegisteredRedirectUri();
    if (key != null && registered != null) {
      for (String candidate : registered) {
        if (candidate != null && key.equals(withoutLoopbackPort(candidate))) {
          return candidate;
        }
      }
    }
    return null;
  }

  private static String withoutLoopbackPort(String value) {
    try {
      URI uri = new URI(value);
      String host = uri.getHost();
      if (!"http".equalsIgnoreCase(uri.getScheme()) || host == null
          || !LOOPBACK_HOSTS.contains(host) || uri.getRawUserInfo() != null
          || uri.getRawFragment() != null || uri.getRawAuthority().endsWith(":")
          || uri.getPort() == 0 || uri.getPort() > 65535) {
        return null;
      }

      // Preserve scheme, host, path and query verbatim, including percent escapes.
      int start = uri.getScheme().length() + 3;
      return value.substring(0, start + host.length())
          + value.substring(start + uri.getRawAuthority().length());
    } catch (URISyntaxException e) {
      return null;
    }
  }

  @Override
  protected boolean redirectMatches(String requestedRedirect, String redirectUri) {

    if (isStrictMatch()) {
      return Strings.nullToEmpty(requestedRedirect).equals(redirectUri);
    }
    return super.redirectMatches(requestedRedirect, redirectUri);
  }

  public boolean isStrictMatch() {
    return strictMatch;
  }
}

