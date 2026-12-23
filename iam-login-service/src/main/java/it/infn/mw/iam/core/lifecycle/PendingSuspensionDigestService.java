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
package it.infn.mw.iam.core.lifecycle;

import static it.infn.mw.iam.core.IamNotificationType.ACCOUNT_PENDING_SUSPENSION;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import it.infn.mw.iam.config.lifecycle.LifecycleProperties;
import it.infn.mw.iam.core.IamDeliveryStatus;
import it.infn.mw.iam.notification.NotificationFactory;
import it.infn.mw.iam.persistence.model.IamAccount;
import it.infn.mw.iam.persistence.model.IamEmailNotification;
import it.infn.mw.iam.persistence.repository.IamEmailNotificationRepository;

@Service
public class PendingSuspensionDigestService {

  public static final Logger LOG = LoggerFactory.getLogger(PendingSuspensionDigestService.class);

  private final LifecycleProperties properties;
  private final IamEmailNotificationRepository notificationRepo;
  private final NotificationFactory notificationFactory;

  public PendingSuspensionDigestService(LifecycleProperties properties,
      IamEmailNotificationRepository notificationRepo, NotificationFactory notificationFactory) {
    this.properties = properties;
    this.notificationRepo = notificationRepo;
    this.notificationFactory = notificationFactory;
  }

  /**
   * Skips the previously queued digests and queues a new one, atomically: if the new digest cannot
   * be created, the old ones are left untouched.
   */
  @Transactional
  public void replacePendingDigests(List<IamAccount> accountsPendingSuspension) {

    for (IamEmailNotification oldDigest : notificationRepo
      .findByNotificationType(ACCOUNT_PENDING_SUSPENSION)) {
      if (oldDigest.getDeliveryStatus() == IamDeliveryStatus.PENDING) {
        oldDigest.setDeliveryStatus(IamDeliveryStatus.SKIPPED);
        notificationRepo.save(oldDigest);
        LOG.debug("Skipped pending digest id={}", oldDigest.getId());
      }
    }

    if (accountsPendingSuspension.isEmpty()) {
      LOG.debug("No accounts pending suspension found");
      return;
    }

    LOG.info("Creating pending suspension digest for {} accounts",
        accountsPendingSuspension.size());
    notificationFactory.createPendingSuspensionAccountsMessage(accountsPendingSuspension,
        properties.getAccount().getExpiredAccountPolicy().getSuspensionGracePeriodDays());
  }
}
