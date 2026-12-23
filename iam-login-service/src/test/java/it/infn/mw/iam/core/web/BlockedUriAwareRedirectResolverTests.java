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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.common.exceptions.InvalidRequestException;
import org.springframework.security.oauth2.common.exceptions.OAuth2Exception;

import it.infn.mw.iam.core.oauth.consent.BlockedUriService;
import it.infn.mw.iam.persistence.model.ApplicationType;
import it.infn.mw.iam.persistence.model.ClientAuthMethod;
import it.infn.mw.iam.persistence.model.ClientDetailsEntity;

@SuppressWarnings("deprecation")
class BlockedUriAwareRedirectResolverTests {

  private final BlockedUriService blocked = mock(BlockedUriService.class);
  private final BlockedUriAwareRedirectResolver resolver =
      new BlockedUriAwareRedirectResolver(blocked, true);
  private final ClientDetailsEntity client = new ClientDetailsEntity();

  BlockedUriAwareRedirectResolverTests() {
    client.setApplicationType(ApplicationType.NATIVE);
    client.setTokenEndpointAuthMethod(ClientAuthMethod.NONE);
    client.setGrantTypes(Set.of("authorization_code"));
    client.setRedirectUris(Set.of("http://127.0.0.1/cb"));
  }

  @Test
  void preservesRequestedPortAndRawComponents() {
    for (String host : Set.of("localhost", "127.0.0.1", "[::1]", "[0:0:0:0:0:0:0:1]")) {
      String base = "http://" + host;
      String suffix = "/cb%2Fapp?x=a%20b";
      client.setRedirectUris(Set.of(base + suffix));
      for (int port : new int[] {1, 49321, 65535}) {
        String requested = base + ":" + port + suffix;
        assertEquals(requested, resolver.resolveRedirect(requested, client));
      }
      assertEquals(Set.of(base + suffix), client.getRegisteredRedirectUri());
    }
  }

  @Test
  void rejectsOtherChanges() {
    for (String uri : Set.of("http://127.0.0.1:0/cb", "http://127.0.0.1:65536/cb",
        "http://127.0.0.1:1234/cb/", "http://127.0.0.1:1234/cb?extra",
        "http://127.0.0.1:1234/cb#fragment", "http://user@127.0.0.1:1234/cb",
        "http://[::1]:1234/cb", "http://127.0.0.1:1234/%63b")) {
      assertThrows(OAuth2Exception.class, () -> resolver.resolveRedirect(uri, client), uri);
    }
  }

  @Test
  void retainsStrictMatchingForOtherRegistrations() {
    for (String base : Set.of("https://127.0.0.1", "https://example.org")) {
      client.setRedirectUris(Set.of(base + "/cb"));
      assertThrows(OAuth2Exception.class, () -> resolver.resolveRedirect(base + ":1234/cb", client));
    }
  }

  @Test
  void allowsChangingRegisteredPortForConfidentialNativeClient() {
    client.setTokenEndpointAuthMethod(ClientAuthMethod.SECRET_BASIC);
    client.setRedirectUris(Set.of("http://127.0.0.1:8080/cb"));
    String uri = "http://127.0.0.1:1234/cb";
    assertEquals(uri, resolver.resolveRedirect(uri, client));
  }

  @Test
  void requiresNativeApplicationAndRedirectGrant() {
    String uri = "http://127.0.0.1:1234/cb";
    client.setApplicationType(null);
    assertEquals(ApplicationType.WEB, client.getApplicationType());
    assertThrows(OAuth2Exception.class, () -> resolver.resolveRedirect(uri, client));
    client.setApplicationType(ApplicationType.WEB);
    assertThrows(OAuth2Exception.class, () -> resolver.resolveRedirect(uri, client));
    client.setApplicationType(ApplicationType.NATIVE);
    client.setGrantTypes(Set.of("client_credentials"));
    assertThrows(OAuth2Exception.class, () -> resolver.resolveRedirect(uri, client));
  }

  @Test
  void checksActualCallbackAgainstDenyList() {
    String uri = "http://127.0.0.1:1234/cb";
    when(blocked.isBlockedUri(uri)).thenReturn(true);
    assertThrows(InvalidRequestException.class, () -> resolver.resolveRedirect(uri, client));
  }
}
