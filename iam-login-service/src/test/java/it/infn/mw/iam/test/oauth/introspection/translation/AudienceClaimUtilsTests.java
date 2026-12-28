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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import it.infn.mw.iam.core.oauth.introspection.translation.TranslationException;
import it.infn.mw.iam.core.oauth.introspection.translation.utility.AudienceClaimUtils;

class AudienceClaimUtilsTests {

  @Test
  void shouldRecognizeAudienceClaim() {
    assertTrue(AudienceClaimUtils.isAudienceClaim("aud"));
    assertFalse(AudienceClaimUtils.isAudienceClaim("audiences"));
    assertFalse(AudienceClaimUtils.isAudienceClaim("entitlements"));
  }

  @Test
  void shouldAllowMappingToSingleEquivalentOrEmptyList() {
    Map<String, List<String>> mapping = Map.of("https://legacy.example.org/rs1",
        List.of("https://rs.example.org/rs1"), "https://legacy.example.org/rs2", List.of());

    assertDoesNotThrow(() -> AudienceClaimUtils.validateMapping(mapping));
  }

  @Test
  void shouldRejectMappingThatWouldAddAnIdentifier() {
    Map<String, List<String>> mapping = Map.of("https://legacy.example.org/rs1",
        List.of("https://rs.example.org/rs1", "https://rs.example.org/rs2"));

    assertThrows(TranslationException.class, () -> AudienceClaimUtils.validateMapping(mapping));
  }

  @Test
  void shouldRejectMappingToBlankIdentifier() {
    Map<String, List<String>> mapping = Map.of("https://legacy.example.org/rs1", List.of(" "));

    assertThrows(TranslationException.class, () -> AudienceClaimUtils.validateMapping(mapping));
  }

  @Test
  void shouldRejectEmptyTranslatedAudience() {
    assertThrows(TranslationException.class,
        () -> AudienceClaimUtils.validateNarrowedAudience(List.of()));
  }

  @Test
  void shouldAllowNonEmptyTranslatedAudience() {
    assertDoesNotThrow(
        () -> AudienceClaimUtils.validateNarrowedAudience(List.of("https://rs.example.org/rs1")));
  }
}
