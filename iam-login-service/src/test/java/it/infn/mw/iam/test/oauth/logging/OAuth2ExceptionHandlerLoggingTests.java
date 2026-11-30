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
package it.infn.mw.iam.test.oauth.logging;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.common.exceptions.InvalidRequestException;
import org.springframework.security.oauth2.common.exceptions.OAuth2Exception;
import org.springframework.security.oauth2.provider.error.WebResponseExceptionTranslator;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import it.infn.mw.iam.core.oauth.OAuth2ExceptionHandler;

@SuppressWarnings("deprecation")
class OAuth2ExceptionHandlerLoggingTests {

  private final Logger logger = (Logger) LoggerFactory.getLogger(OAuth2ExceptionHandler.class);
  private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
  private Level previousLevel;

  @BeforeEach
  void setUp() {
    previousLevel = logger.getLevel();
    logger.setLevel(Level.INFO);
    appender.start();
    logger.addAppender(appender);
  }

  @AfterEach
  void tearDown() {
    logger.detachAppender(appender);
    logger.setLevel(previousLevel);
    appender.stop();
  }

  @Test
  void escapesUntrustedOAuth2ErrorBeforeLogging() throws Exception {
    @SuppressWarnings("unchecked")
    WebResponseExceptionTranslator<OAuth2Exception> translator =
        mock(WebResponseExceptionTranslator.class);
    OAuth2ExceptionHandler handler = new OAuth2ExceptionHandler(translator);

    handler.handleException(new InvalidRequestException("invalid\r\nFORGED-EVENT\u001b[31m"));

    assertEquals(1, appender.list.size());
    String loggedMessage = appender.list.get(0).getFormattedMessage();
    assertTrue(loggedMessage.contains("invalid__FORGED-EVENT_[31m"));
    assertFalse(loggedMessage.contains("\r"));
    assertFalse(loggedMessage.contains("\n"));
    assertFalse(loggedMessage.contains("\u001b"));
  }
}
