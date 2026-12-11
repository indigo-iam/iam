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
package it.infn.mw.iam.test.lifecycle;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doThrow;

import java.time.Duration;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.SpyBean;
import org.springframework.test.context.TestPropertySource;

import it.infn.mw.iam.IamLoginService;
import it.infn.mw.iam.core.IamDeliveryStatus;
import it.infn.mw.iam.core.IamNotificationType;
import it.infn.mw.iam.core.lifecycle.ExpiredAccountsHandler;
import it.infn.mw.iam.core.lifecycle.PendingSuspensionNotificationTask;
import it.infn.mw.iam.core.user.IamAccountService;
import it.infn.mw.iam.notification.NotificationFactory;
import it.infn.mw.iam.persistence.model.IamAccount;
import it.infn.mw.iam.persistence.model.IamEmailNotification;
import it.infn.mw.iam.persistence.repository.IamEmailNotificationRepository;
import it.infn.mw.iam.test.config.ClockConfig;
import it.infn.mw.iam.test.core.CoreControllerTestSupport;
import it.infn.mw.iam.test.notification.NotificationTestConfig;
import it.infn.mw.iam.test.util.clock.MutableClock;

// Not @Transactional on purpose: a test-level transaction would wrap the service's own
// transaction, so the commit/rollback behaviour under test would never actually happen
@SpringBootTest(classes = {IamLoginService.class, CoreControllerTestSupport.class,
    ClockConfig.class, NotificationTestConfig.class})
@TestPropertySource(
  properties = {"lifecycle.account.expiredAccountPolicy.suspensionGracePeriodDays=7",
    "lifecycle.account.expiredAccountPolicy.removalGracePeriodDays=30",
    "lifecycle.account.expiredAccountPolicy.removeExpiredAccounts=true",
    "notification.disable=false", "notification.adminAddress=admin@test.example"})
class PendingSuspensionDigestAtomicityTests {

  @Autowired
  IamAccountService accountService;

  @Autowired
  ExpiredAccountsHandler handler;

  @Autowired
  PendingSuspensionNotificationTask task;

  @Autowired
  IamEmailNotificationRepository notificationRepo;

  @Autowired
  MutableClock clock;

  @SpyBean
  NotificationFactory notificationFactory;

  IamAccount account;

  @BeforeEach
  void setup() {
    IamAccount a = IamAccount.newAccount();
    a.setUuid(UUID.randomUUID().toString());
    a.setUsername("test-digest-atomicity");
    a.setActive(true);
    a.getUserInfo().setGivenName("Test");
    a.getUserInfo().setFamilyName("Test");
    a.getUserInfo().setEmail("test.digest.atomicity@cern.ch");
    a.setEndTime(null);
    a.getLabels().clear();

    account = accountService.createAccount(a);
    clock.advance(Duration.ofHours(1));
  }

  @AfterEach
  void cleanup() {
    Mockito.reset(notificationFactory);
    notificationRepo.deleteAll(
        notificationRepo.findByNotificationType(IamNotificationType.ACCOUNT_PENDING_SUSPENSION));
    accountService.deleteAccount(accountService.findByUuid(account.getUuid()).orElseThrow());
  }

  @Test
  void testOldDigestStaysPendingWhenReplacementCreationFails() {

    accountService.setAccountEndTime(account, Date.from(clock.daysBefore(1)));
    handler.handleExpiredAccounts();

    task.createPendingSuspensionDigest();

    List<IamEmailNotification> digests =
        notificationRepo.findByNotificationType(IamNotificationType.ACCOUNT_PENDING_SUSPENSION);
    assertThat(digests, hasSize(1));
    Long oldDigestId = digests.get(0).getId();
    assertThat(digests.get(0).getDeliveryStatus(), is(IamDeliveryStatus.PENDING));

    doThrow(new IllegalStateException("Simulated digest creation failure"))
      .when(notificationFactory)
      .createPendingSuspensionAccountsMessage(anyList(), anyLong());

    assertThrows(IllegalStateException.class, task::createPendingSuspensionDigest);

    digests =
        notificationRepo.findByNotificationType(IamNotificationType.ACCOUNT_PENDING_SUSPENSION);
    assertThat(digests, hasSize(1));
    assertThat(digests.get(0).getId(), is(oldDigestId));
    assertThat(digests.get(0).getDeliveryStatus(), is(IamDeliveryStatus.PENDING));
  }
}
