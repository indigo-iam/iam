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
package it.infn.mw.iam.test.oauth.introspection.translation;

import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.equalTo;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;

import it.infn.mw.iam.IamLoginService;
import it.infn.mw.iam.core.oauth.introspection.model.TokenTypeHint;
import it.infn.mw.iam.test.util.TokenGetterUtils;

@AutoConfigureMockMvc
@SpringBootTest(classes = {IamLoginService.class}, webEnvironment = WebEnvironment.MOCK)
class ProxiedIntrospectionTranslationTests extends TokenGetterUtils {

  public static final String EXTERNAL_ISSUER = "https://test-issuer.example.org";
  public static final String CLIENT_ID = "client";
  public static final String SCOPES = "openid profile email";

  @MockBean
  private OpaqueTokenIntrospector opaqueTokenIntrospector;

  @Autowired
  private Clock clock;

  @Test
  void testProxiedIntrospectionAppliesTranslationRules() throws Exception {

    Map<String, Object> attrs = new HashMap<>();
    attrs.put("active", true);
    attrs.put("iss", EXTERNAL_ISSUER);
    attrs.put("client_id", CLIENT_ID);
    attrs.put("scope", SCOPES);
    attrs.put("groups", List.of("old-group", "legacy-admin", "developers"));
    attrs.put("roles", List.of("user", "admin", "operator"));

    OAuth2AuthenticatedPrincipal principal =
        new DefaultOAuth2AuthenticatedPrincipal(attrs, List.of());

    String token = buildPlainJwt(EXTERNAL_ISSUER, "1234", CLIENT_ID, SCOPES, clock.instant());

    when(opaqueTokenIntrospector.introspect(token)).thenReturn(principal);

    mvc
      .perform(post(INTROSPECTION_ENDPOINT)
        .with(httpBasic(PROTECTED_RESOURCE_ID, PROTECTED_RESOURCE_SECRET))
        .contentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE)
        .param("token", token)
        .param("token_type_hint", TokenTypeHint.ACCESS_TOKEN.name()))

      .andExpect(status().isOk())
      .andExpect(jsonPath("$.active", equalTo(true)))
      .andExpect(jsonPath("$.iss", equalTo(EXTERNAL_ISSUER)))
      .andExpect(jsonPath("$.client_id", equalTo(CLIENT_ID)))
      .andExpect(jsonPath("$.scope", equalTo(SCOPES)))

      // MAP_VALUES
      .andExpect(jsonPath("$.groups", contains("new-group", "admin", "super-admin", "developers")))

      // FILTER_VALUES
      .andExpect(jsonPath("$.roles", contains("user", "admin")));
  }

  @Test
  void testProxiedIntrospectionWithoutApplicableRules() throws Exception {

    String externalIssuer = "https://another-issuer.example.com";

    Map<String, Object> attrs = new HashMap<>();
    attrs.put("active", true);
    attrs.put("iss", externalIssuer);
    attrs.put("client_id", CLIENT_ID);
    attrs.put("scope", SCOPES);
    attrs.put("groups", List.of("old-group", "legacy-admin", "developers"));
    attrs.put("roles", List.of("user", "admin", "operator"));

    OAuth2AuthenticatedPrincipal principal =
        new DefaultOAuth2AuthenticatedPrincipal(attrs, List.of());

    String token = buildPlainJwt(externalIssuer, "1234", CLIENT_ID, SCOPES, clock.instant());

    when(opaqueTokenIntrospector.introspect(token)).thenReturn(principal);

    mvc
      .perform(post(INTROSPECTION_ENDPOINT)
        .with(httpBasic(PROTECTED_RESOURCE_ID, PROTECTED_RESOURCE_SECRET))
        .contentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE)
        .param("token", token)
        .param("token_type_hint", TokenTypeHint.ACCESS_TOKEN.name()))

      .andExpect(status().isOk())
      .andExpect(jsonPath("$.active", equalTo(true)))
      .andExpect(jsonPath("$.iss", equalTo(externalIssuer)))
      .andExpect(jsonPath("$.groups", contains("old-group", "legacy-admin", "developers")))
      .andExpect(jsonPath("$.roles", contains("user", "admin", "operator")));
  }

  @Test
  void testProxiedIntrospectionRemovesClaimWhenFilterResultIsEmpty() throws Exception {

    Map<String, Object> attrs = new HashMap<>();
    attrs.put("active", true);
    attrs.put("iss", EXTERNAL_ISSUER);
    attrs.put("client_id", CLIENT_ID);
    attrs.put("scope", SCOPES);
    attrs.put("groups", List.of("old-group", "developers"));
    attrs.put("roles", List.of("operator", "developer"));

    OAuth2AuthenticatedPrincipal principal =
        new DefaultOAuth2AuthenticatedPrincipal(attrs, List.of());

    String token = buildPlainJwt(EXTERNAL_ISSUER, "1234", CLIENT_ID, SCOPES, clock.instant());

    when(opaqueTokenIntrospector.introspect(token)).thenReturn(principal);

    mvc
      .perform(post(INTROSPECTION_ENDPOINT)
        .with(httpBasic(PROTECTED_RESOURCE_ID, PROTECTED_RESOURCE_SECRET))
        .contentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE)
        .param("token", token)
        .param("token_type_hint", TokenTypeHint.ACCESS_TOKEN.name()))

      .andExpect(status().isOk())
      .andExpect(jsonPath("$.active", equalTo(true)))
      .andExpect(jsonPath("$.groups", contains("new-group", "developers")))
      .andExpect(jsonPath("$.roles").doesNotExist());
  }
}
