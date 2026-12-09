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
package it.infn.mw.iam.core.oauth.introspection.translation.utility;

import java.util.List;
import java.util.Map;

import it.infn.mw.iam.core.oauth.introspection.translation.TranslationException;

public final class AudienceClaimUtils {

  public static final String AUDIENCE_CLAIM = "aud";

  private AudienceClaimUtils() {
    // Utility class
  }

  public static boolean isAudienceClaim(String claimName) {
    return AUDIENCE_CLAIM.equals(claimName);
  }

  /**
   * Translation of the aud claim MUST NOT broaden the set of Resource Servers for which the token
   * is intended, so each source value can map to at most one explicitly configured equivalent
   * identifier (or an empty list, to drop it).
   */
  public static void validateMapping(Map<String, List<String>> mapping) {

    for (Map.Entry<String, List<String>> entry : mapping.entrySet()) {

      List<String> replacements = entry.getValue();

      if (replacements.size() > 1) {
        throw new TranslationException(
            "Audience mapping values cannot broaden the audience: at most one equivalent "
                + "identifier is allowed per source value: " + entry.getKey());
      }

      if (replacements.size() == 1 && replacements.get(0).isBlank()) {
        throw new TranslationException(
            "Audience mapping values must be explicit identifiers: " + entry.getKey());
      }
    }
  }

  /**
   * The result of an audience translation can only narrow the set of intended Resource Servers, but
   * it must not leave the token with no audience at all.
   */
  public static void validateNarrowedAudience(List<String> audienceValues) {

    if (audienceValues.isEmpty()) {
      throw new TranslationException(
          "Audience translation would leave no intended Resource Servers");
    }
  }
}
