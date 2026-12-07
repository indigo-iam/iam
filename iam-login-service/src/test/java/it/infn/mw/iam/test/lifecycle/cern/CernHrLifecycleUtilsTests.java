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
package it.infn.mw.iam.test.lifecycle.cern;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.Set;

import org.junit.jupiter.api.Test;

import it.infn.mw.iam.api.registration.cern.dto.ParticipationDTO;
import it.infn.mw.iam.core.lifecycle.cern.CernHrLifecycleUtils;

class CernHrLifecycleUtilsTests {

  private final Clock clock = Clock.fixed(Instant.parse("2026-12-02T12:00:00Z"), ZoneOffset.UTC);

  private ParticipationDTO participation(String start, String end) {
    ParticipationDTO p = new ParticipationDTO();
    p.setExperiment("ATLAS");
    p.setStartDate(start == null ? null : Date.from(Instant.parse(start)));
    p.setEndDate(end == null ? null : Date.from(Instant.parse(end)));
    return p;
  }

  @Test
  void futureUnlimitedParticipationIsExcluded() {
    ParticipationDTO future = participation("2026-12-10T00:00:00Z", null);
    assertTrue(
        CernHrLifecycleUtils.getMostRecentMembership(Set.of(future), "atlas", clock).isEmpty());
  }

  @Test
  void currentParticipationTakesPrecedenceOverFutureParticipation() {
    ParticipationDTO current = participation("2026-11-01T00:00:00Z", "2026-12-05T00:00:00Z");
    ParticipationDTO future = participation("2026-12-10T00:00:00Z", null);
    assertSame(current,
        CernHrLifecycleUtils.getMostRecentMembership(Set.of(current, future), "atlas", clock)
          .orElseThrow());
  }

  @Test
  void participationStartingTodayIsIncluded() {
    ParticipationDTO current = participation("2026-12-02T12:00:00Z", null);
    assertSame(current,
        CernHrLifecycleUtils.getMostRecentMembership(Set.of(current), "atlas", clock)
          .orElseThrow());
  }

  @Test
  void missingStartDateIsExcluded() {
    ParticipationDTO missing = participation(null, null);
    assertTrue(
        CernHrLifecycleUtils.getMostRecentMembership(Set.of(missing), "atlas", clock).isEmpty());
  }

  @Test
  void expiredParticipationIsRetainedForLifecycleSynchronization() {
    ParticipationDTO expired = participation("2026-11-01T00:00:00Z", "2026-11-30T00:00:00Z");
    ParticipationDTO future = participation("2026-12-10T00:00:00Z", null);
    assertSame(expired,
        CernHrLifecycleUtils.getMostRecentMembership(Set.of(expired, future), "atlas", clock)
          .orElseThrow());
  }
}
