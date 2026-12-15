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
package it.infn.mw.iam;

import static it.infn.mw.iam.util.LogUtils.sanitizeForLogging;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationFailedEvent;
import org.springframework.context.ApplicationListener;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.stereotype.Component;

@Component
public class ApplicationFailedEventListener implements ApplicationListener<ApplicationFailedEvent> {

  public static final Logger LOG = LoggerFactory.getLogger(ApplicationFailedEventListener.class);

  @Override
  public void onApplicationEvent(ApplicationFailedEvent event) {

    Throwable root =
        NestedExceptionUtils.getMostSpecificCause(event.getException());

    if (LOG.isErrorEnabled()) {
      LOG.error("Application failed to start: {}", sanitizeForLogging(root.getMessage()));
    }
    if (LOG.isDebugEnabled()) {
      LOG.debug("Cause: {}",
          sanitizeForLogging(event.getException().getCause().getMessage()));
    }
  }
}
