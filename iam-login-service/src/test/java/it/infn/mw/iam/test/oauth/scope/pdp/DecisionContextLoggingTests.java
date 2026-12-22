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
package it.infn.mw.iam.test.oauth.scope.pdp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import com.google.common.cache.CacheBuilder;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import it.infn.mw.iam.core.oauth.scope.pdp.DecisionContext;
import it.infn.mw.iam.persistence.model.IamAccount;
import it.infn.mw.iam.persistence.model.IamScopePolicy;

class DecisionContextLoggingTests {

  private static final String SCOPE = "scope\r\nread";
  private final Logger logger = (Logger) LoggerFactory.getLogger(DecisionContext.class);
  private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
  private final IamAccount account = mock(IamAccount.class);
  private final IamScopePolicy policy = mock(IamScopePolicy.class);
  private Level previousLevel;
  private DecisionContext context;

  @BeforeEach
  void setUp() {
    previousLevel = logger.getLevel();
    logger.setLevel(Level.DEBUG);
    appender.start();
    logger.addAppender(appender);
    when(account.getUsername()).thenReturn("test\nuser");
    when(policy.getDescription()).thenReturn("test\rpolicy");
    when(policy.getMatchingPolicy()).thenReturn(IamScopePolicy.MatchingPolicy.EQ);
    when(policy.getScopes()).thenReturn(Set.of(SCOPE));
    context = new DecisionContext(CacheBuilder.newBuilder().build(), Set.of(SCOPE));
  }

  @AfterEach
  void tearDown() {
    logger.detachAppender(appender);
    logger.setLevel(previousLevel);
    appender.stop();
  }

  @Test
  void permitLogsSanitizedFieldsAndPreservesOriginalScope() {
    when(policy.isPermit()).thenReturn(true);
    context.applyPolicy(policy, account);

    assertEquals(Set.of(SCOPE), context.getAllowedScopes());
    assertLogged("Decision context created", "scope__read");
    assertLogged("Evaluating", "test_policy", "scope__read", "test_user");
    assertLogged("PERMITS", "test_policy", "scope__read", "test_user");
  }

  @Test
  void denyOverridesLaterPermitAndBothDecisionsAreLoggedSafely() {
    when(policy.isPermit()).thenReturn(false, true);
    context.applyPolicy(policy, account);
    context.applyPolicy(policy, account);

    assertFalse(context.hasUnprocessedScopes());
    assertTrue(context.getAllowedScopes().isEmpty());
    assertLogged("DENIES", "test_policy", "scope__read", "test_user");
    assertLogged("Former DENY overrides", "scope__read");
  }

  @Test
  void nonMatchingPolicyLogsSanitizedFieldsAndLeavesScopeUnprocessed() {
    when(policy.getScopes()).thenReturn(Set.of("other"));
    context.applyPolicy(policy, account);

    assertTrue(context.hasUnprocessedScopes());
    assertLogged("NOT APPLICABLE", "test_policy", "scope__read", "test_user");
  }

  private void assertLogged(String marker, String... expectedFields) {
    String message = appender.list.stream()
      .map(ILoggingEvent::getFormattedMessage)
      .filter(m -> m.contains(marker))
      .findFirst()
      .orElseThrow(() -> new AssertionError("Missing log message containing " + marker));
    assertFalse(message.contains("\r"));
    assertFalse(message.contains("\n"));
    for (String field : expectedFields) {
      assertTrue(message.contains(field), message);
    }
  }
}
