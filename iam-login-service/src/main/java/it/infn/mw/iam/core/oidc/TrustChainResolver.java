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
package it.infn.mw.iam.core.oidc;

import static it.infn.mw.iam.util.LogUtils.sanitizeForLogging;

import static it.infn.mw.iam.core.oidc.FederationException.invalidTrustChain;

import java.net.MalformedURLException;
import java.net.URL;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityStatement;
import com.nimbusds.openid.connect.sdk.federation.entities.FederationMetadataType;

import it.infn.mw.iam.authn.oidc.RestTemplateFactory;

@Service
@Profile("openid-federation")
public class TrustChainResolver {

  public static final Logger LOG = LoggerFactory.getLogger(TrustChainResolver.class);

  private RestTemplate restTemplate;

  public TrustChainResolver(RestTemplateFactory restTemplateFactory) {

    this.restTemplate = restTemplateFactory.newRestTemplate();
  }

  private EntityStatement fetchEntityConfiguration(String entityId) throws FederationException {
    URL baseUrl;
    try {
      baseUrl = new URL(entityId);
      if (!"https".equalsIgnoreCase(baseUrl.getProtocol())) {
        throw invalidTrustChain("Only HTTPS URLs are allowed: " + entityId);
      }
      String normalizedEntityId =
          entityId.endsWith("/") ? entityId.substring(0, entityId.length() - 1) : entityId;
      URL metadataUrl = new URL(normalizedEntityId + "/.well-known/openid-federation");
      String jwt = restTemplate.getForObject(metadataUrl.toString(), String.class);
      return EntityStatement.parse(jwt);
    } catch (MalformedURLException e) {
      throw invalidTrustChain("Invalid entityId URL: " + entityId, e);
    } catch (Exception e) {
      throw invalidTrustChain("Failed to fetch EC: " + e.getMessage(), e);
    }
  }

  private EntityStatement fetchEntityStatement(String fetchEndpoint, String issuer, String subject)
      throws FederationException {

    String url = String.format("%s?sub=%s", fetchEndpoint, subject);
    String jwt = restTemplate.getForObject(url, String.class);

    EntityStatement es;
    try {
      es = EntityStatement.parse(jwt);
    } catch (ParseException e) {
      throw invalidTrustChain("Failed to fetch entity statement: " + issuer + " -> " + subject, e);
    }

    if (!issuer.equals(es.getClaimsSet().getIssuer().getValue())
        || !subject.equals(es.getClaimsSet().getSubject().getValue())) {
      throw invalidTrustChain("Entity statement mismatch (iss/sub)");
    }

    return es;
  }

  /**
   * Resolve the Trust Chain starting from an entity_id
   * 
   * @throws FederationException
   */
  public List<List<EntityStatement>> resolveFromEntityId(String entityId)
      throws FederationException {
    EntityStatement ec = fetchEntityConfiguration(entityId);
    return resolveFromEntityConfiguration(ec);
  }

  /**
   * Resolve the Trust Chain starting from an EntityConfiguration already provided
   * 
   * @throws FederationException
   */
  public List<List<EntityStatement>> resolveFromEntityConfiguration(EntityStatement ec)
      throws FederationException {
    return buildChain(ec, new HashSet<>());
  }

  /**
   * Recursion to build the Trust Chain up to a Trust Anchor
   * 
   * @throws FederationException
   */
  private List<List<EntityStatement>> buildChain(EntityStatement subordinateEC,
      Set<String> seenEntityIds) throws FederationException {

    String subId = subordinateEC.getEntityID().getValue();

    if (!seenEntityIds.add(subId)) {
      throw invalidTrustChain("Loop detected at " + subId);
    }

    // If it is a Trust Anchor (self-signed) it ends the chain
    if (subordinateEC.isTrustAnchor()) {
      List<List<EntityStatement>> chain = new ArrayList<>();
      chain.add(List.of(subordinateEC));
      return chain;
    }

    List<List<EntityStatement>> chains = new ArrayList<>();
    int invalidChains = 0;

    for (EntityID superior : subordinateEC.getClaimsSet().getAuthorityHints()) {
      try {
        // 1. Download EC of superior
        EntityStatement superiorEC = fetchEntityConfiguration(superior.getValue());

        // 2. Extract fetch_endpoint from the metadata
        var fedMeta =
            superiorEC.getClaimsSet().getMetadata(FederationMetadataType.FEDERATION_ENTITY);
        if (fedMeta == null || fedMeta.get("federation_fetch_endpoint") == null) {
          throw invalidTrustChain("No fetch_endpoint for " + superior.getValue());
        }
        String fetchEndpoint = fedMeta.get("federation_fetch_endpoint").toString();

        // 3. Make the request fetch?sub=...
        EntityStatement subordinateES =
            fetchEntityStatement(fetchEndpoint, superior.getValue(), subId);

        // 4. Recourse to the trust anchor
        List<List<EntityStatement>> forwardChains =
            buildChain(superiorEC, new HashSet<>(seenEntityIds));

        for (List<EntityStatement> chain : forwardChains) {
          List<EntityStatement> newChain = new ArrayList<>();
          newChain.add(subordinateEC);
          newChain.add(subordinateES);
          newChain.addAll(chain);
          chains.add(newChain);
        }
      } catch (FederationException e) {
        invalidChains++;
        if (LOG.isWarnEnabled()) {
          LOG.warn("Failed to resolve authority {} for entity {}: {}",
              sanitizeForLogging(superior.getValue()), sanitizeForLogging(subId),
              sanitizeForLogging(e.getMessage()));
        }
      }
    }

    if (invalidChains == subordinateEC.getClaimsSet().getAuthorityHints().size()) {
      throw invalidTrustChain("No valid chains for " + subId);
    }

    return chains;
  }
}
