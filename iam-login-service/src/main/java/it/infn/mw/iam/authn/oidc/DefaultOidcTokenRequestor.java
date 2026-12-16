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

import static org.springframework.http.HttpStatus.BAD_REQUEST;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

import org.apache.commons.codec.binary.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestOperations;

import com.fasterxml.jackson.databind.ObjectMapper;

import it.infn.mw.iam.authn.oidc.model.TokenEndpointErrorResponse;
import it.infn.mw.iam.config.oidc.OidcClient;
import it.infn.mw.iam.persistence.model.ClientAuthMethod;

public class DefaultOidcTokenRequestor implements OidcTokenRequestor {

  public static final Logger LOG = LoggerFactory.getLogger(DefaultOidcTokenRequestor.class);

  public static final String REDIRECT_URI_SESSION_VARIABLE = "redirect_uri";

  final RestTemplateFactory restTemplateFactory;
  final ObjectMapper jacksonObjectMapper;

  public DefaultOidcTokenRequestor(RestTemplateFactory restTemplateFactory, ObjectMapper mapper) {
    this.restTemplateFactory = restTemplateFactory;
    this.jacksonObjectMapper = mapper;
  }

  private void basicAuthRequest(OidcClient oidcClientConfig, HttpHeaders headers) {

    String encodedClientId = URLEncoder.encode(oidcClientConfig.clientId(), StandardCharsets.UTF_8);

    String encodedClientSecret =
        URLEncoder.encode(oidcClientConfig.clientSecret(), StandardCharsets.UTF_8);

    String auth = encodedClientId + ":" + encodedClientSecret;
    String authHeader = "Basic " + Base64.encodeBase64String(auth.getBytes(StandardCharsets.UTF_8));

    headers.set(HttpHeaders.AUTHORIZATION, authHeader);
  }

  protected void formAuthRequest(OidcClient oidcClientConfig,
      MultiValueMap<String, String> requestParams) {

    requestParams.add("client_id", oidcClientConfig.clientId());
    requestParams.add("client_secret", oidcClientConfig.clientSecret());
  }

  protected HttpEntity<MultiValueMap<String, String>> prepareTokenRequest(
      OidcClient oidcClientConfig, MultiValueMap<String, String> tokenRequestParams) {

    HttpHeaders headers = new HttpHeaders();

    ClientAuthMethod tokenEndpointAuthMethod = oidcClientConfig.tokenEndpointAuthMethod();

    switch (tokenEndpointAuthMethod) {

      case SECRET_BASIC:
        basicAuthRequest(oidcClientConfig, headers);
        break;
      case SECRET_POST:
        formAuthRequest(oidcClientConfig, tokenRequestParams);
        break;
      case NONE:
        break;
      default:
        throw new AuthenticationServiceException(
            "Unsupported token endpoint authentication method");
    }

    return new HttpEntity<>(tokenRequestParams, headers);
  }

  Optional<TokenEndpointErrorResponse> parseErrorResponse(HttpClientErrorException e) {
    try {
      TokenEndpointErrorResponse response = jacksonObjectMapper
        .readValue(e.getResponseBodyAsByteArray(), TokenEndpointErrorResponse.class);

      return Optional.of(response);
    } catch (Exception jsonParsingError) {
      if (LOG.isErrorEnabled()) {
        LOG.error("Error parsing OIDC token endpoint response: {}",
            sanitizeForLogging(jsonParsingError.getMessage()));
      }

      return Optional.empty();
    }
  }

  @Override
  public String requestTokens(String tokenEndpoint, OidcClient client,
      MultiValueMap<String, String> tokenRequestParams) {

    RestOperations restTemplate = restTemplateFactory.newRestTemplate();

    try {

      return restTemplate.postForObject(tokenEndpoint,
          prepareTokenRequest(client, tokenRequestParams), String.class);

    } catch (HttpClientErrorException e) {

      if (e.getStatusCode().equals(BAD_REQUEST)) {
        parseErrorResponse(e).ifPresent(er -> {

          String errorMessage = String.format("Token request error: %s '%s'", er.getError(),
              er.getErrorDescription());

          throw new OidcClientError(errorMessage, er.getError(), er.getErrorDescription(),
              er.getErrorUri());

        });
      }

      String errorMessage = String.format("Token request error: %s", e.getMessage());
      throw new OidcClientError(errorMessage, e);
    } catch (RestClientException e) {
      String errorMessage = String.format("Token request error: %s", e.getMessage());
      throw new OidcClientError(errorMessage, e);
    }
  }

}
